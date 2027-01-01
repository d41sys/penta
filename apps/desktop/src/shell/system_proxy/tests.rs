#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;

use super::*;
use weft::Runtime;

/// Keeps each setting of each service in a file beside it, and answers as `networksetup` does.
/// A line of `refuse` names a command that is refused. `places` has a line for each service:
/// its id, its network location and its name; `location` is the current one.
const STAND_IN: &str = r#"#!/bin/sh
d=$(dirname "$0")/services
if grep -qx -e "$1 $2" "$d/../refuse"; then
  echo "** Error: Command requires admin privileges."
  exit 14
fi
p="$d/../places"
case "$1" in
  -extract)
    here=$(cat "$d/../location")
    case "$2" in
      CurrentSet) printf '/Sets/%s' "$here" ;;
      Sets.$here.Network.Service) sed -n "s/|$here|.*//p" "$p" ;;
      NetworkServices) cut -d'|' -f1 "$p" ;;
      NetworkServices.*.UserDefinedName)
        id=${2#NetworkServices.}; sed -n "s/^${id%.UserDefinedName}|[^|]*|//p" "$p" ;;
      *) exit 1 ;;
    esac ;;
  -listallnetworkservices)
    echo "An asterisk (*) denotes that a network service is disabled."
    here=$(cat "$d/../location")
    sed -n "s/^[^|]*|$here|//p" "$p" ;;
  -getinfo) cat "$d/$2/info" ;;
  -getwebproxy|-getsecurewebproxy)
    IFS='|' read -r on server port auth < "$d/$2/${1#-get}"
    printf 'Enabled: %s\nServer: %s\nPort: %s\nAuthenticated Proxy Enabled: %s\n' \
      "$on" "$server" "$port" "$auth" ;;
  -setwebproxy|-setsecurewebproxy) echo "Yes|$3|$4|0" > "$d/$2/${1#-set}" ;;
  -setwebproxystate|-setsecurewebproxystate)
    f="$d/$2/${1#-set}"; f=${f%state}
    IFS='|' read -r on server port auth < "$f"
    [ "$3" = on ] && on=Yes || on=No
    echo "$on|$server|$port|$auth" > "$f" ;;
  -getautoproxyurl) printf 'URL: http://pac.test/\nEnabled: %s\n' "$(cat "$d/$2/config")" ;;
  -setautoproxystate) [ "$3" = on ] && echo Yes > "$d/$2/config" || echo No > "$d/$2/config" ;;
  -getproxyautodiscovery) echo "Auto Proxy Discovery: $(cat "$d/$2/discovery")" ;;
  -setproxyautodiscovery) [ "$3" = on ] && echo On > "$d/$2/discovery" || echo Off > "$d/$2/discovery" ;;
  *) exit 9 ;;
esac
"#;

const PENTA: &str = "Yes|127.0.0.1|8788|0";

struct Mac(tempfile::TempDir);

impl Mac {
    /// Wi-Fi without a proxy, a dock that had one, a cable without an address and a VPN that
    /// is off.
    fn new() -> Mac {
        let mac = Mac(tempfile::tempdir().unwrap());
        let tool = mac.0.path().join("networksetup");
        std::fs::write(&tool, STAND_IN).unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        mac.refuse("");
        mac.service("Wi-Fi", "192.168.2.17", "No||0|0", "No||0|0", "No", "Off");
        mac.service(
            "USB Dock",
            "10.0.0.4",
            "Yes|proxy.corp|3128|0",
            "No|old.corp|8080|0",
            "Yes",
            "On",
        );
        mac.service("Cable", "none", "No||0|0", "No||0|0", "No", "Off");
        mac.service("*VPN", "10.9.0.2", "No||0|0", "No||0|0", "No", "Off");
        mac.write(
            "places",
            "A1|home|Wi-Fi\nA2|home|USB Dock\nA3|home|Cable\nA4|home|*VPN\nB1|work|Office\n",
        );
        mac.write("location", "home");
        mac
    }

    fn write(&self, file: &str, text: &str) {
        std::fs::write(self.0.path().join(file), text).unwrap();
    }

    fn service(&self, name: &str, ip: &str, web: &str, secure: &str, config: &str, disc: &str) {
        let dir = self.0.path().join("services").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let info = format!("DHCP Configuration\nIP address: {ip}\nIPv6 IP address: none\n");
        for (file, text) in [
            ("info", info.as_str()),
            ("webproxy", web),
            ("securewebproxy", secure),
            ("config", config),
            ("discovery", disc),
        ] {
            std::fs::write(dir.join(file), format!("{text}\n")).unwrap();
        }
    }

    fn refuse(&self, command: &str) {
        std::fs::write(self.0.path().join("refuse"), format!("{command}\n")).unwrap();
    }

    fn setting(&self, service: &str, file: &str) -> String {
        let path = self.0.path().join("services").join(service).join(file);
        std::fs::read_to_string(path).unwrap().trim().to_string()
    }

    fn all(&self) -> BTreeMap<PathBuf, String> {
        let mut all = BTreeMap::new();
        for service in std::fs::read_dir(self.0.path().join("services")).unwrap() {
            for file in std::fs::read_dir(service.unwrap().path()).unwrap() {
                let path = file.unwrap().path();
                all.insert(path.clone(), std::fs::read_to_string(&path).unwrap());
            }
        }
        all
    }

    fn saved(&self) -> PathBuf {
        self.0.path().join("run").join(SAVED)
    }

    fn penta(&self) -> Arc<SystemProxy> {
        let at = |file: &str| self.0.path().join(file);
        let programs = Programs {
            networksetup: at("networksetup"),
            plutil: at("networksetup"),
            preferences: at("places"),
        };
        SystemProxy::over(programs, at("run"))
    }
}

/// Turn it on; whether there was a proxy before.
fn on(penta: &SystemProxy) -> Result<bool, Fault> {
    penta.turn_on("127.0.0.1:8788".parse().unwrap(), penta.asked())
}

#[test]
fn off_leaves_every_setting_as_it_was() {
    let mac = Mac::new();
    let before = mac.all();
    let penta = mac.penta();
    assert_eq!(on(&penta), Ok(true));
    assert!(penta.is_on());
    for service in ["Wi-Fi", "USB Dock"] {
        assert_eq!(mac.setting(service, "webproxy"), PENTA);
        assert_eq!(mac.setting(service, "securewebproxy"), PENTA);
        assert_eq!(mac.setting(service, "config"), "No");
        assert_eq!(mac.setting(service, "discovery"), "Off");
    }
    assert_eq!(mac.setting("Cable", "webproxy"), "No||0|0");
    assert_eq!(mac.setting("*VPN", "webproxy"), "No||0|0");
    let mode = std::fs::metadata(mac.saved()).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    assert_eq!(penta.turn_off(), Ok(Back::All));
    assert_eq!(mac.all(), before);
    assert!(!mac.saved().exists());
    assert_eq!(penta.turn_off(), Ok(Back::NotOn));
}

#[test]
fn a_service_with_a_new_name_is_put_back_and_a_removed_one_is_forgotten() {
    let mac = Mac::new();
    let penta = mac.penta();
    on(&penta).unwrap();
    let services = mac.0.path().join("services");
    std::fs::rename(services.join("Wi-Fi"), services.join("Home net")).unwrap();
    mac.write("places", "A1|home|Home net\n");
    assert_eq!(penta.turn_off(), Ok(Back::All));
    assert_eq!(mac.setting("Home net", "webproxy"), "No||0|0");
    assert_eq!(mac.setting("Home net", "securewebproxy"), "No||0|0");
    assert!(!mac.saved().exists());
}

#[test]
fn another_network_location_waits_until_it_is_back() {
    let mac = Mac::new();
    mac.service("Office", "10.1.0.2", "No||0|0", "No||0|0", "No", "Off");
    let before = mac.all();
    let penta = mac.penta();
    on(&penta).unwrap();
    mac.write("location", "work");
    let left = Ok(Back::ButFor("Wi-Fi, USB Dock".to_string()));
    assert_eq!(penta.turn_off(), left);
    assert!(!penta.is_on() && mac.saved().exists());
    assert_eq!(mac.setting("Wi-Fi", "webproxy"), PENTA);

    // Used here meanwhile: the old settings of the other location are kept.
    on(&penta).unwrap();
    assert_eq!(mac.setting("Office", "webproxy"), PENTA);
    assert_eq!(penta.turn_off(), left);
    assert_eq!(mac.setting("Office", "webproxy"), "No||0|0");
    drop(penta);

    let next = mac.penta();
    assert_eq!(next.recover(), left);
    mac.write("location", "home");
    assert_eq!(next.recover(), Ok(Back::All));
    assert_eq!(mac.all(), before);
    assert!(!mac.saved().exists());
}

#[test]
fn the_address_of_penta_is_never_kept_as_an_old_setting() {
    let mac = Mac::new();
    mac.service("Wi-Fi", "10.0.0.2", PENTA, PENTA, "No", "Off");
    let penta = mac.penta();
    on(&penta).unwrap();
    assert_eq!(penta.turn_off(), Ok(Back::All));
    assert!(mac.setting("Wi-Fi", "webproxy").starts_with("No|"));
    assert!(mac.setting("Wi-Fi", "securewebproxy").starts_with("No|"));
}

#[test]
fn the_next_start_after_a_crash_puts_the_settings_back() {
    let mac = Mac::new();
    let before = mac.all();
    let crashed = mac.penta();
    on(&crashed).unwrap();

    // While it runs, another Penta neither undoes it nor takes over.
    let next = mac.penta();
    assert_eq!(next.recover(), Ok(Back::NotOn));
    assert_eq!(on(&next), Err(Fault::InUse));
    assert_eq!(mac.setting("Wi-Fi", "webproxy"), PENTA);

    drop(crashed);
    assert_eq!(next.recover(), Ok(Back::All));
    assert_eq!(mac.all(), before);
    assert_eq!(next.recover(), Ok(Back::NotOn));
}

#[test]
fn a_refusal_half_way_through_puts_back_what_was_changed() {
    for refused in [
        "-setwebproxy Wi-Fi",
        "-setsecurewebproxy Wi-Fi",
        "-setproxyautodiscovery USB Dock",
    ] {
        let mac = Mac::new();
        let before = mac.all();
        let penta = mac.penta();
        mac.refuse(refused);
        let why = "Command requires admin privileges.".to_string();
        assert_eq!(on(&penta), Err(Fault::Refused(why)), "{refused}");
        assert_eq!(mac.all(), before, "{refused}");
        assert!(!penta.is_on() && !mac.saved().exists(), "{refused}");
    }
}

#[test]
fn what_could_not_be_put_back_is_tried_again() {
    let mac = Mac::new();
    let before = mac.all();
    let penta = mac.penta();
    on(&penta).unwrap();
    // The old address is set, and with it the proxy is on, but it cannot be turned off.
    mac.refuse("-setsecurewebproxystate USB Dock");
    assert!(matches!(penta.turn_off(), Err(Fault::NotBack(_))));
    assert!(penta.is_on());
    assert_eq!(mac.setting("Wi-Fi", "webproxy"), "No||0|0");
    mac.refuse("");
    drop(penta);
    assert_eq!(mac.penta().recover(), Ok(Back::All));
    assert_eq!(mac.all(), before);
}

#[test]
fn a_setting_a_person_changed_meanwhile_stays() {
    let mac = Mac::new();
    let penta = mac.penta();
    on(&penta).unwrap();
    for service in ["Wi-Fi", "USB Dock"] {
        let setting = format!("services/{service}/webproxy");
        mac.write(&setting, "Yes|mine.test|9000|0\n");
    }
    assert_eq!(penta.turn_off(), Ok(Back::All));
    // Its configuration file would be asked before the proxy the person chose.
    assert_eq!(mac.setting("USB Dock", "config"), "No");
    assert_eq!(mac.setting("USB Dock", "discovery"), "Off");
    assert_eq!(mac.setting("Wi-Fi", "webproxy"), "Yes|mine.test|9000|0");
    assert_eq!(mac.setting("Wi-Fi", "securewebproxy"), "No||0|0");
}

#[test]
fn a_proxy_that_signs_in_is_left_alone() {
    let mac = Mac::new();
    mac.service("Wi-Fi", "10.0.0.2", "Yes|corp|1|1", "No||0|0", "No", "Off");
    let before = mac.all();
    assert_eq!(on(&mac.penta()), Err(Fault::SignIn("Wi-Fi".to_string())));
    assert_eq!(mac.all(), before);
}

#[test]
fn a_stop_puts_the_settings_back_and_wins_over_a_start() {
    let mac = Mac::new();
    let before = mac.all();
    let penta = mac.penta();
    on(&penta).unwrap();
    let asked = penta.asked();
    let report = tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(policy::stop::stop_all(policy::stop::STOP_WAIT));
    assert!(report.notes.iter().any(|note| note == NOTE_BACK));
    assert_eq!(mac.all(), before);
    let late = penta.turn_on("127.0.0.1:8788".parse().unwrap(), asked);
    assert_eq!(late, Err(Fault::Stopped));
    assert_eq!(mac.all(), before);
}

#[test]
fn the_switch_starts_the_proxy_and_stopping_it_or_leaving_puts_the_mac_back() {
    let temp = tempfile::tempdir().unwrap();
    let folder =
        crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
            .unwrap();
    let mac = Mac::new();
    let before = mac.all();
    let mut app = App::new(&folder, true);
    app.mac_proxy = mac.penta();
    let mut rt = Runtime::new(app, crate::view, (1280.0, 800.0), 1.0, false);
    crate::setup(&mut rt, true);
    let host = rt.state().host.clone().unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    host.runtime()
        .block_on(host.save_listener("127.0.0.1".to_string(), port))
        .unwrap();

    let settled = |rt: &mut Runtime<App>, toggle: fn(&mut App)| {
        rt.update(|app, _| toggle(app));
        let end = Instant::now() + Duration::from_secs(20);
        while rt.state().proxy_busy && Instant::now() < end {
            rt.run_proxied();
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!rt.state().proxy_busy);
    };
    settled(&mut rt, App::toggle_mac_proxy);
    assert!(rt.state().mac_proxy.is_on());
    assert_eq!(rt.state().proxy_addr, Some(format!("127.0.0.1:{port}")));
    let penta = format!("Yes|127.0.0.1|{port}|0");
    assert_eq!(mac.setting("Wi-Fi", "webproxy"), penta);

    settled(&mut rt, App::toggle_proxy);
    assert_eq!(rt.state().proxy_addr, None);
    assert_eq!(mac.all(), before);

    settled(&mut rt, App::toggle_mac_proxy);
    assert_eq!(mac.setting("Wi-Fi", "webproxy"), penta);
    // While the old settings cannot be put back, the workspace stays and quitting warns once.
    mac.refuse("-setwebproxystate Wi-Fi");
    let other =
        crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("v"), "V")
            .unwrap();
    rt.update(|app, act| app.switch_workspace(act, other));
    assert_eq!(rt.state().host.as_ref().unwrap().folder, host.folder);
    assert!(rt.state().proxy_addr.is_some());
    rt.update(|app, _| assert!(!app.mac_proxy_lets_go()));
    assert!(rt.state().mac_proxy.is_on());
    rt.update(|app, _| assert!(app.mac_proxy_lets_go()));
    mac.refuse("");
    rt.update(|app, _| app.shutdown_for_exit());
    assert_eq!(mac.all(), before);
}
