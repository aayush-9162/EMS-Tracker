//! Reading and setting the computer's Wi-Fi through the native WLAN API.
//!
//! The agent runs as LocalSystem, which may manage all-user Wi-Fi profiles, so
//! scanning and (re-)joining a network work without a signed-in user. Reading
//! uses the WLAN API directly (locale-independent, unlike parsing `netsh`).

use anyhow::{anyhow, bail};
use ems_proto::{WifiNetwork, WifiReport};
use std::collections::BTreeMap;
use windows::core::{GUID, PCWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WiFi::{
    WlanCloseHandle, WlanConnect, WlanEnumInterfaces, WlanFreeMemory, WlanGetAvailableNetworkList, WlanOpenHandle, WlanScan, WlanSetProfile,
    DOT11_AUTH_ALGORITHM, DOT11_AUTH_ALGO_80211_OPEN, DOT11_AUTH_ALGO_80211_SHARED_KEY, DOT11_AUTH_ALGO_RSNA, DOT11_AUTH_ALGO_RSNA_PSK, DOT11_AUTH_ALGO_WPA,
    DOT11_AUTH_ALGO_WPA_PSK, DOT11_SSID, WLAN_AVAILABLE_NETWORK_LIST, WLAN_CONNECTION_PARAMETERS, wlan_connection_mode_profile,
    WLAN_INTERFACE_INFO_LIST, dot11_BSS_type_infrastructure,
};

/// Bit in `WLAN_AVAILABLE_NETWORK::dwFlags` meaning "connected to this now".
const NET_CONNECTED: u32 = 0x0000_0001;
/// Bit meaning "a saved profile exists for this network".
const NET_HAS_PROFILE: u32 = 0x0000_0002;
const WLAN_API_VERSION_2_0: u32 = 0x0000_0002;

/// Closes the WLAN client handle when it goes out of scope.
struct Client(HANDLE);
impl Drop for Client {
    fn drop(&mut self) {
        unsafe {
            let _ = WlanCloseHandle(self.0, None);
        }
    }
}

fn open() -> anyhow::Result<Client> {
    let mut negotiated = 0u32;
    let mut handle = HANDLE::default();
    let code = unsafe { WlanOpenHandle(WLAN_API_VERSION_2_0, None, &mut negotiated, &mut handle) };
    if code != 0 {
        bail!("WlanOpenHandle failed (error {code}) — the Wi-Fi service may be off");
    }
    Ok(Client(handle))
}

/// The GUID of the first wireless interface, or `None` when the computer has no
/// usable Wi-Fi adapter.
fn first_interface(client: &Client) -> anyhow::Result<Option<GUID>> {
    let mut list: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
    let code = unsafe { WlanEnumInterfaces(client.0, None, &mut list) };
    if code != 0 {
        bail!("WlanEnumInterfaces failed (error {code})");
    }
    if list.is_null() {
        return Ok(None);
    }
    let guid = unsafe {
        let count = (*list).dwNumberOfItems as usize;
        let guid = (count > 0).then(|| (*(*list).InterfaceInfo.as_ptr()).InterfaceGuid);
        WlanFreeMemory(list as *const _);
        guid
    };
    Ok(guid)
}

fn ssid_text(ssid: &DOT11_SSID) -> String {
    let len = (ssid.uSSIDLength as usize).min(ssid.ucSSID.len());
    String::from_utf8_lossy(&ssid.ucSSID[..len]).trim_end_matches('\0').to_string()
}

fn security_label(secured: bool, auth: DOT11_AUTH_ALGORITHM) -> String {
    if !secured {
        return "Open".into();
    }
    match auth {
        DOT11_AUTH_ALGO_80211_OPEN => "Open".into(),
        DOT11_AUTH_ALGO_80211_SHARED_KEY => "WEP".into(),
        DOT11_AUTH_ALGO_WPA | DOT11_AUTH_ALGO_WPA_PSK => "WPA-Personal".into(),
        DOT11_AUTH_ALGO_RSNA => "WPA2-Enterprise".into(),
        DOT11_AUTH_ALGO_RSNA_PSK => "WPA2-Personal".into(),
        _ => "Secured".into(),
    }
}

/// Lists the networks the computer can currently see, and which it is on.
pub fn scan() -> anyhow::Result<WifiReport> {
    let client = open()?;
    let Some(guid) = first_interface(&client)? else {
        return Ok(WifiReport { adapter_present: false, connected_ssid: None, networks: Vec::new() });
    };

    // Ask for a fresh scan, then give the radio a moment before reading the list.
    unsafe {
        let _ = WlanScan(client.0, &guid, None, None, None);
    }
    std::thread::sleep(std::time::Duration::from_secs(4));

    let mut list: *mut WLAN_AVAILABLE_NETWORK_LIST = std::ptr::null_mut();
    let code = unsafe { WlanGetAvailableNetworkList(client.0, &guid, 0, None, &mut list) };
    if code != 0 || list.is_null() {
        bail!("WlanGetAvailableNetworkList failed (error {code})");
    }

    // Keep the strongest entry per SSID; blank SSIDs (hidden) are dropped.
    let mut by_ssid: BTreeMap<String, WifiNetwork> = BTreeMap::new();
    let mut connected_ssid = None;
    unsafe {
        let count = (*list).dwNumberOfItems as usize;
        let base = (*list).Network.as_ptr();
        for i in 0..count {
            let net = &*base.add(i);
            let ssid = ssid_text(&net.dot11Ssid);
            if ssid.is_empty() {
                continue;
            }
            let connected = net.dwFlags & NET_CONNECTED != 0;
            if connected {
                connected_ssid = Some(ssid.clone());
            }
            let entry = WifiNetwork {
                ssid: ssid.clone(),
                signal: net.wlanSignalQuality.min(100) as u8,
                security: security_label(net.bSecurityEnabled.as_bool(), net.dot11DefaultAuthAlgorithm),
                connected,
                saved: net.dwFlags & NET_HAS_PROFILE != 0,
            };
            by_ssid
                .entry(ssid)
                .and_modify(|e| {
                    if entry.signal > e.signal {
                        e.signal = entry.signal;
                    }
                    e.connected |= entry.connected;
                    e.saved |= entry.saved;
                })
                .or_insert(entry);
        }
        WlanFreeMemory(list as *const _);
    }

    let mut networks: Vec<WifiNetwork> = by_ssid.into_values().collect();
    networks.sort_by(|a, b| b.connected.cmp(&a.connected).then(b.signal.cmp(&a.signal)));
    Ok(WifiReport { adapter_present: true, connected_ssid, networks })
}

/// Escapes a value for inclusion in the profile XML.
fn xml_escape(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '&' => "&amp;".into(),
            '<' => "&lt;".into(),
            '>' => "&gt;".into(),
            '"' => "&quot;".into(),
            '\'' => "&apos;".into(),
            other => other.to_string(),
        })
        .collect()
}

/// A WLAN profile for an all-user, auto-connecting network. An empty password
/// means an open network.
fn profile_xml(ssid: &str, password: Option<&str>) -> String {
    let name = xml_escape(ssid);
    let security = match password {
        Some(p) if !p.is_empty() => format!(
            "<authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption><useOneX>false</useOneX></authEncryption>\
             <sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>{}</keyMaterial></sharedKey>",
            xml_escape(p)
        ),
        _ => "<authEncryption><authentication>open</authentication><encryption>none</encryption><useOneX>false</useOneX></authEncryption>".into(),
    };
    format!(
        "<?xml version=\"1.0\"?>\
         <WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">\
         <name>{name}</name>\
         <SSIDConfig><SSID><name>{name}</name></SSID></SSIDConfig>\
         <connectionType>ESS</connectionType><connectionMode>auto</connectionMode>\
         <MSM><security>{security}</security></MSM>\
         </WLANProfile>"
    )
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Saves (overwriting) an all-user profile for `ssid` with `password` on the
/// open interface. Shared by `save` and `connect`.
fn set_profile(client: &Client, guid: &GUID, ssid: &str, password: Option<&str>) -> anyhow::Result<()> {
    let xml = wide(&profile_xml(ssid, password));
    let mut reason = 0u32;
    let code = unsafe { WlanSetProfile(client.0, guid, 0, PCWSTR(xml.as_ptr()), PCWSTR::null(), true, None, &mut reason) };
    if code != 0 {
        bail!("saving the Wi-Fi profile failed (error {code}, reason {reason})");
    }
    Ok(())
}

/// Stores an all-user profile for `ssid` with `password` locally, WITHOUT
/// connecting. The computer keeps its current connection; the profile is kept
/// (for days, across reboots) until it is asked to connect. This is the first,
/// safe half of a staged Wi-Fi change.
pub fn save(ssid: &str, password: Option<&str>) -> anyhow::Result<()> {
    if ssid.trim().is_empty() {
        bail!("no network name given");
    }
    let client = open()?;
    let guid = first_interface(&client)?.ok_or_else(|| anyhow!("this computer has no Wi-Fi adapter"))?;
    set_profile(&client, &guid, ssid, password)
}

/// Saves (overwriting) the profile if a password is given, then asks the
/// computer to connect to `ssid`. The association happens afterwards; the next
/// scan shows whether it took.
pub fn connect(ssid: &str, password: Option<&str>) -> anyhow::Result<()> {
    if ssid.trim().is_empty() {
        bail!("no network name given");
    }
    let client = open()?;
    let guid = first_interface(&client)?.ok_or_else(|| anyhow!("this computer has no Wi-Fi adapter"))?;

    // A password lets connect stand on its own (re-apply the profile first),
    // so it works even if the earlier save never reached this computer.
    if password.is_some() {
        set_profile(&client, &guid, ssid, password)?;
    }

    let profile = wide(ssid);
    let params = WLAN_CONNECTION_PARAMETERS {
        wlanConnectionMode: wlan_connection_mode_profile,
        strProfile: PCWSTR(profile.as_ptr()),
        pDot11Ssid: std::ptr::null_mut(),
        pDesiredBssidList: std::ptr::null_mut(),
        dot11BssType: dot11_BSS_type_infrastructure,
        dwFlags: 0,
    };
    let code = unsafe { WlanConnect(client.0, &guid, &params, None) };
    if code != 0 {
        bail!("the connect request failed (error {code})");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_escapes_and_switches_on_password() {
        let open = profile_xml("Cafe & Co", None);
        assert!(open.contains("<name>Cafe &amp; Co</name>"));
        assert!(open.contains("<authentication>open</authentication>"));
        assert!(!open.contains("sharedKey"));

        let secured = profile_xml("GCG", Some("p@ss<\"'>"));
        assert!(secured.contains("<authentication>WPA2PSK</authentication>"));
        assert!(secured.contains("<keyMaterial>p@ss&lt;&quot;&apos;&gt;</keyMaterial>"));
    }
}
