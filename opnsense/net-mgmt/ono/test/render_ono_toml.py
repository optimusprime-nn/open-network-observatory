#!/usr/bin/env python3
# Copyright (C) 2026 Open Network Observatory contributors
# SPDX-License-Identifier: Apache-2.0
"""Render the plugin's ono.toml Jinja template outside OPNsense and check it.

The Jinja environment mirrors OPNsense's configd template engine
(src/opnsense/service/modules/template.py: trim_blocks, the "do" and
"loopcontrols" extensions, the regex_replace filter) and a copy of the
exists/empty/getNodeByTag helpers. This is a stand-in, not the real engine:
passing here does not prove the template renders on an appliance.

Checks:
  * model defaults (read from General.xml) render to the docs/CONFIG.md
    defaults, except the two listen addresses and discovery.enabled, which the plugin deliberately changes;
  * awkward strings (quotes, backslashes, IPv6) survive TOML round-trips;
  * every rendered key exists in the docs/CONFIG.md contract;
  * packaging/freebsd/ono.toml.sample parses and only uses contract keys;
  * the rc.conf.d template toggles ono_enable.

Needs Python 3.11+ (tomllib) and jinja2. Exit status 0 on success.
"""

import copy
import pathlib
import re
import sys
import tomllib
import xml.etree.ElementTree as ET

import jinja2

HERE = pathlib.Path(__file__).resolve().parent
PLUGIN = HERE.parent
REPO = PLUGIN.parent.parent.parent
TEMPLATES = PLUGIN / "src/opnsense/service/templates"
MODEL = PLUGIN / "src/opnsense/mvc/app/models/OPNsense/ONO/General.xml"
CONFIG_MD = REPO / "docs/CONFIG.md"
SAMPLE = REPO / "packaging/freebsd/ono.toml.sample"

V3_KEYS = {"user", "auth_protocol", "auth_password", "priv_protocol", "priv_password"}
PROXMOX_KEYS = {"url", "token_id", "token_secret", "token_secret_file", "ca_file", "verify_tls", "guest_agent"}
VMWARE_KEYS = {"url", "username", "password", "password_file", "ca_file", "verify_tls"}


class Helpers:
    """Subset of OPNsense's template_helpers.Helpers used by the templates."""

    def __init__(self, data):
        self._data = data

    def getNodeByTag(self, tag):
        node = self._data
        for item in tag.split("."):
            if isinstance(node, dict) and item in node:
                node = node[item]
            else:
                return None
        return node

    def toList(self, tag):
        """A list field as a list: configd gives one item as a dict."""
        node = self.getNodeByTag(tag)
        if node is None:
            return []
        return node if isinstance(node, list) else [node]

    def exists(self, tag):
        return self.getNodeByTag(tag) is not None

    def empty(self, tag):
        node = self.getNodeByTag(tag)
        if node is None or len(node) == 0:
            return True
        return hasattr(node, "strip") and node.strip() in ("", "0")


def env():
    e = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(TEMPLATES)),
        trim_blocks=True,
        extensions=["jinja2.ext.do", "jinja2.ext.loopcontrols"],
        undefined=jinja2.StrictUndefined,
    )
    e.filters["regex_replace"] = lambda value, pattern, replacement: re.sub(pattern, replacement, value)
    return e


def render(name, data):
    tpl = env().get_template(name)
    return tpl.render(dict(data, helpers=Helpers(data)))


def model_defaults():
    root = ET.parse(MODEL).getroot()
    items = root.find("items")
    out = {}
    for section in items:
        out[section.tag] = {}
        for field in section:
            default = field.find("Default")
            # configd drops empty elements, so fields without a default are absent.
            if default is not None and default.text:
                out[section.tag][field.tag] = default.text
    return {"OPNsense": {"ONO": out}}


def contract():
    text = CONFIG_MD.read_text(encoding="utf-8")
    block = re.search(r"```toml\n(.*?)```", text, re.S).group(1)
    return tomllib.loads(block)


def check_keys(doc, ref, where):
    errors = []
    for section, table in doc.items():
        if section not in ref:
            errors.append(f"{where}: unknown table [{section}]")
            continue
        for key, value in table.items():
            if section == "proxmox" and key == "servers":
                for server in value:
                    extra = set(server) - PROXMOX_KEYS
                    if extra:
                        errors.append(f"{where}: unknown [[proxmox.servers]] keys {sorted(extra)}")
                continue
            if section == "vmware" and key == "servers":
                for server in value:
                    extra = set(server) - VMWARE_KEYS
                    if extra:
                        errors.append(f"{where}: unknown [[vmware.servers]] keys {sorted(extra)}")
                continue
            if section == "snmp" and key == "v3":
                for user in value:
                    extra = set(user) - V3_KEYS
                    if extra:
                        errors.append(f"{where}: unknown [[snmp.v3]] keys {sorted(extra)}")
                continue
            if key not in ref[section]:
                errors.append(f"{where}: unknown key {section}.{key}")
            elif type(value) is not type(ref[section][key]):
                errors.append(f"{where}: {section}.{key} is {type(value).__name__}, contract has {type(ref[section][key]).__name__}")
    return errors


def main():
    errors = []
    ref = contract()

    # 1. Defaults.
    data = model_defaults()
    out = render("OPNsense/ONO/ono.toml", data)
    doc = tomllib.loads(out)
    errors += check_keys(doc, ref, "defaults")
    expected = copy.deepcopy(ref)
    expected["server"]["listen"] = "127.0.0.1:8787"
    expected["netflow"]["listen"] = "127.0.0.1:2056"
    expected["discovery"]["enabled"] = False
    expected["server"]["tls"] = True
    expected["syslog"]["listen"] = "127.0.0.1:5514"
    expected["traps"]["listen"] = "127.0.0.1:10162"
    expected["server"]["frame_ancestors"] = ["https:"]
    expected["storage"]["path"] = "/var/db/ono/ono.db"
    # Firewall-sized defaults (docs/OPNSENSE_FREEBSD.md).
    expected["storage"]["raw_retention_hours"] = 24
    expected["storage"]["max_db_mb"] = 256
    expected["discovery"]["workers"] = 16
    expected["discovery"]["timeout_ms"] = 1500
    expected["discovery"]["max_hosts"] = 1024
    # Fingerprinting: the cheap methods on, multicast and banners off.
    for method in ("netbios", "mdns", "ssdp", "banners"):
        expected["discovery"][method] = False
    for section, table in doc.items():
        for key, value in table.items():
            if value != expected[section][key]:
                errors.append(f"defaults: {section}.{key} = {value!r}, expected {expected[section][key]!r}")
    if "v3" in doc["snmp"]:
        errors.append("defaults: [[snmp.v3]] rendered without a user")
    if "servers" in doc["proxmox"]:
        errors.append("defaults: [[proxmox.servers]] rendered without a server")
    if "servers" in doc["vmware"]:
        errors.append("defaults: [[vmware.servers]] rendered without a server")

    # 2. Awkward values.
    d = copy.deepcopy(data)
    ono = d["OPNsense"]["ONO"]
    ono["general"].update(listen_address="::1", listen_port="9000", token="abc/def+ghi=jkl_mno-pqr~")
    ono["netflow"].update(listen_address="0.0.0.0", allow="192.0.2.1,2001:db8::1", enabled="0")
    ono["discovery"].update(networks="192.168.1.0/24,10.0.0.0/8", exclude="192.168.1.1", tcp_ports="22, 443", interval_minutes="0",
                           ntp="0", mdns="1", banners="1")
    ono["snmp"].update(
        communities='public,we"ird\\one, spaced one ',
        v3_user="ono",
        v3_auth_protocol="sha256",
        v3_auth_password='p"a\\ss word',
        v3_priv_protocol="aes",
        v3_priv_password="priv\tpassé",
    )
    doc = tomllib.loads(render("OPNsense/ONO/ono.toml", d))
    errors += check_keys(doc, ref, "awkward")
    want = {
        ("server", "listen"): "[::1]:9000",
        ("server", "token"): "abc/def+ghi=jkl_mno-pqr~",
        ("netflow", "listen"): "0.0.0.0:2056",
        ("netflow", "allow"): ["192.0.2.1", "2001:db8::1"],
        ("netflow", "enabled"): False,
        ("discovery", "networks"): ["192.168.1.0/24", "10.0.0.0/8"],
        ("discovery", "exclude"): ["192.168.1.1"],
        ("discovery", "tcp_ports"): [22, 443],
        ("discovery", "interval_minutes"): 0,
        ("discovery", "ntp"): False,
        ("discovery", "mdns"): True,
        ("discovery", "banners"): True,
        ("discovery", "mac_vendor"): True,
        ("snmp", "communities"): ["public", 'we"ird\\one', "spaced one"],
    }
    for (section, key), value in want.items():
        if doc[section][key] != value:
            errors.append(f"awkward: {section}.{key} = {doc[section][key]!r}, expected {value!r}")
    v3 = doc["snmp"].get("v3")
    if v3 != [{"user": "ono", "auth_protocol": "sha256", "auth_password": 'p"a\\ss word',
               "priv_protocol": "aes", "priv_password": "privpassé"}]:
        errors.append(f"awkward: snmp.v3 = {v3!r}")

    # 2b. Host names: the firewall's names plus extra ones, lower-cased, no duplicates.
    d = copy.deepcopy(data)
    d["system"] = {"hostname": "OPN1", "domain": "example.net"}
    d["OPNsense"]["ONO"]["general"]["allowed_hosts"] = "ono.example.net, opn1.EXAMPLE.net,proxy.example.org"
    doc = tomllib.loads(render("OPNsense/ONO/ono.toml", d))
    hosts = doc["server"]["allowed_hosts"]
    if hosts != ["opn1", "opn1.example.net", "ono.example.net", "proxy.example.org"]:
        errors.append(f"host names: allowed_hosts = {hosts!r}")
    if doc["server"].get("cert", "") != "" or doc["server"].get("key", "") != "":
        errors.append("host names: cert/key must stay empty (export_cert.php writes the default files)")

    # 2c. Proxmox: one [[proxmox.servers]] per enabled list entry with a URL
    # (ONO skips one without a token and shows why), plus the single server
    # of plugin 0.1_4/0.1_5 until its migration ran, unless listed already.
    d = copy.deepcopy(data)
    pve = d["OPNsense"]["ONO"]["proxmox"]
    pve.update(enabled="1", poll_minutes="15")
    secret = "0f0e0d0c-0b0a-0908-0706-050403020100"
    pve["servers"] = {"server": [
        {"@uuid": "11111111-2222-3333-4444-555555555555", "enabled": "1", "description": "pve1",
         "url": "https://pve1.example.net:8006", "token_id": "ono@pve!observatory", "token_secret": secret,
         "ca": "5f1a2b3c4d5e6", "verify_tls": "1", "guest_agent": "0"},
        {"@uuid": "66666666-7777-8888-9999-000000000000", "enabled": "1",
         "url": "https://pve-nas.example.net:8006", "token_id": "ono@pve!observatory", "verify_tls": "0", "guest_agent": "1"},
        {"@uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "enabled": "0",
         "url": "https://off.example.net:8006", "token_id": "ono@pve!x", "token_secret": secret},
    ]}
    doc = tomllib.loads(render("OPNsense/ONO/ono.toml", d))
    errors += check_keys(doc, ref, "proxmox")
    want = [
        {"url": "https://pve1.example.net:8006", "token_id": "ono@pve!observatory", "token_secret": secret,
         "ca_file": "/usr/local/etc/ono/proxmox-ca-11111111-2222-3333-4444-555555555555.pem",
         "verify_tls": True, "guest_agent": False},
        {"url": "https://pve-nas.example.net:8006", "token_id": "ono@pve!observatory", "token_secret": "",
         "ca_file": "", "verify_tls": False, "guest_agent": True},
    ]
    if doc["proxmox"].get("servers") != want or doc["proxmox"]["enabled"] is not True or doc["proxmox"]["poll_minutes"] != 15:
        errors.append(f"proxmox list: {doc['proxmox']!r}")
    # One entry: configd hands it over as a dict, not a list.
    pve["servers"] = {"server": pve["servers"]["server"][0]}
    doc = tomllib.loads(render("OPNsense/ONO/ono.toml", d))
    if doc["proxmox"].get("servers") != want[:1]:
        errors.append(f"proxmox single entry: {doc['proxmox']!r}")
    # The old single server: rendered until migrated, not twice.
    pve.update(url="https://pve1.example.net:8006", token_id="ono@pve!observatory", token_secret=secret)
    doc = tomllib.loads(render("OPNsense/ONO/ono.toml", d))
    if len(doc["proxmox"]["servers"]) != 1:
        errors.append(f"proxmox: the old field duplicated a listed server: {doc['proxmox']!r}")
    del pve["servers"]
    pve.update(ca="5f1a2b3c4d5e6")
    doc = tomllib.loads(render("OPNsense/ONO/ono.toml", d))
    old = doc["proxmox"].get("servers", [{}])[0]
    if old.get("url") != "https://pve1.example.net:8006" or old.get("ca_file") != "/usr/local/etc/ono/proxmox-ca.pem":
        errors.append(f"proxmox: the old single server was not rendered: {doc['proxmox']!r}")

    # 2d. VMware: one [[vmware.servers]] per enabled list entry with an
    # address; the password keeps quotes, backslashes and spaces.
    d = copy.deepcopy(data)
    vmw = d["OPNsense"]["ONO"]["vmware"]
    vmw.update(enabled="1", poll_minutes="20")
    pw = ' p"a\\ss w0rd '
    vmw["servers"] = {"server": [
        {"@uuid": "11111111-2222-3333-4444-555555555555", "enabled": "1", "description": "vc",
         "url": "https://vcenter.example.net", "username": "ono@vsphere.local", "password": pw,
         "ca": "5f1a2b3c4d5e6", "verify_tls": "1"},
        {"@uuid": "66666666-7777-8888-9999-000000000000", "enabled": "1",
         "url": "https://esxi1.example.net/", "username": "ono", "verify_tls": "0"},
        {"@uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "enabled": "0",
         "url": "https://off.example.net", "username": "x", "password": "y"},
    ]}
    doc = tomllib.loads(render("OPNsense/ONO/ono.toml", d))
    errors += check_keys(doc, ref, "vmware")
    want = [
        {"url": "https://vcenter.example.net", "username": "ono@vsphere.local", "password": pw,
         "ca_file": "/usr/local/etc/ono/vmware-ca-11111111-2222-3333-4444-555555555555.pem", "verify_tls": True},
        {"url": "https://esxi1.example.net/", "username": "ono", "password": "", "ca_file": "", "verify_tls": False},
    ]
    if doc["vmware"].get("servers") != want or doc["vmware"]["enabled"] is not True or doc["vmware"]["poll_minutes"] != 20:
        errors.append(f"vmware list: {doc['vmware']!r}")
    vmw["servers"] = {"server": vmw["servers"]["server"][0]}
    doc = tomllib.loads(render("OPNsense/ONO/ono.toml", d))
    if doc["vmware"].get("servers") != want[:1]:
        errors.append(f"vmware single entry: {doc['vmware']!r}")

    # 3. Section missing entirely (plugin installed, never saved).
    doc = tomllib.loads(render("OPNsense/ONO/ono.toml", {"OPNsense": {}}))
    errors += check_keys(doc, ref, "empty")
    if (doc["server"]["listen"] != "127.0.0.1:8787"
            or doc["discovery"]["tcp_ports"] != ref["discovery"]["tcp_ports"]
            or doc["snmp"]["communities"] != ["public"]):
        errors.append(f"empty: unexpected {doc['server']} / {doc['discovery']} / {doc['snmp']}")

    # 3b. Saved model whose list fields were cleared: configd omits them.
    d = copy.deepcopy(data)
    del d["OPNsense"]["ONO"]["discovery"]["tcp_ports"]
    del d["OPNsense"]["ONO"]["snmp"]["communities"]
    doc = tomllib.loads(render("OPNsense/ONO/ono.toml", d))
    if doc["discovery"]["tcp_ports"] != [] or doc["snmp"]["communities"] != []:
        errors.append(f"cleared lists: {doc['discovery']['tcp_ports']!r} / {doc['snmp']['communities']!r}")

    # 4. Sample config shipped in the FreeBSD package.
    sample = tomllib.loads(SAMPLE.read_text(encoding="utf-8"))
    errors += check_keys(sample, ref, "ono.toml.sample")

    # 5. rc.conf.d.
    on = copy.deepcopy(data)
    on["OPNsense"]["ONO"]["general"]["enabled"] = "1"
    if 'ono_enable="YES"' not in render("OPNsense/ONO/rc.conf.d", on):
        errors.append("rc.conf.d: enabled=1 did not give ono_enable=YES")
    if 'ono_enable="NO"' not in render("OPNsense/ONO/rc.conf.d", data):
        errors.append("rc.conf.d: enabled=0 did not give ono_enable=NO")

    if errors:
        print("\n".join(errors))
        return 1
    print("ono.toml template: defaults, escaping, empty model, sample and rc.conf.d checks passed")
    print("--- rendered with model defaults ---")
    print(render("OPNsense/ONO/ono.toml", data))
    return 0


if __name__ == "__main__":
    sys.exit(main())
