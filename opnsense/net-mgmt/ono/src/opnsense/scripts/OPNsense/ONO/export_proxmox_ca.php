#!/usr/local/bin/php
<?php

/*
 * Copyright (C) 2026 Open Network Observatory contributors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Copy the authority chosen for each Proxmox and VMware server (Services:
 * Network Observatory: Settings: Proxmox, VMware) from System: Trust into
 * /usr/local/etc/ono/proxmox-ca-<uuid>.pem or vmware-ca-<uuid>.pem, the
 * ca_file ono.toml names for that [[proxmox.servers]] or [[vmware.servers]]
 * entry; the single server of plugin 0.1_4/0.1_5 uses proxmox-ca.pem. Files
 * no entry uses any more are removed.
 *
 * Runs as root from service.sh before every start and restart. Takes no
 * arguments. Exit status 0 unless a file could not be written.
 */

require_once 'script/load_phalcon.php';

use OPNsense\Core\Config;

const ONO_DIR = '/usr/local/etc/ono';
const ONO_GROUP = 'ono';

function ono_log($msg)
{
    echo "ono server authority: {$msg}\n";
}

function ca_pem($config, $refid)
{
    if ($refid === '' || !isset($config->ca)) {
        return null;
    }
    foreach ($config->ca as $ca) {
        if ((string)$ca->refid === $refid) {
            $raw = base64_decode((string)$ca->crt, true);
            return ($raw === false || trim($raw) === '') ? null : trim($raw) . "\n";
        }
    }
    return null;
}

$config = Config::getInstance()->object();
$pve = isset($config->OPNsense->ONO->proxmox) ? $config->OPNsense->ONO->proxmox : null;

/* file name => authority refid */
$wanted = [];
if ($pve !== null) {
    if (isset($pve->servers->server)) {
        foreach ($pve->servers->server as $server) {
            $uuid = preg_replace('/[^0-9a-fA-F-]/', '', (string)$server['uuid']);
            $refid = trim((string)$server->ca);
            if ($uuid !== '' && $refid !== '' && (string)$server->enabled !== '0') {
                $wanted["proxmox-ca-{$uuid}.pem"] = $refid;
            }
        }
    }
    if (trim((string)$pve->url) !== '' && trim((string)$pve->ca) !== '') {
        $wanted['proxmox-ca.pem'] = trim((string)$pve->ca);
    }
}
if (isset($config->OPNsense->ONO->vmware->servers->server)) {
    foreach ($config->OPNsense->ONO->vmware->servers->server as $server) {
        $uuid = preg_replace('/[^0-9a-fA-F-]/', '', (string)$server['uuid']);
        $refid = trim((string)$server->ca);
        if ($uuid !== '' && $refid !== '' && (string)$server->enabled !== '0') {
            $wanted["vmware-ca-{$uuid}.pem"] = $refid;
        }
    }
}

if (!is_dir(ONO_DIR)) {
    ono_log(ONO_DIR . ' does not exist');
    exit(1);
}
$status = 0;
foreach ($wanted as $name => $refid) {
    $path = ONO_DIR . '/' . $name;
    $pem = ca_pem($config, $refid);
    if ($pem === null) {
        ono_log("authority {$refid} not found in System: Trust");
        continue;
    }
    if (@file_get_contents($path) === $pem) {
        continue;
    }
    $tmp = $path . '.tmp.' . getmypid();
    if (file_put_contents($tmp, $pem) !== strlen($pem) || !chgrp($tmp, ONO_GROUP)
        || !chmod($tmp, 0644) || !rename($tmp, $path)) {
        @unlink($tmp);
        ono_log("could not write {$path}");
        $status = 1;
        continue;
    }
    ono_log("exported to {$path}");
}
$exported = array_merge(glob(ONO_DIR . '/proxmox-ca*.pem') ?: [], glob(ONO_DIR . '/vmware-ca*.pem') ?: []);
foreach ($exported as $path) {
    if (!isset($wanted[basename($path)])) {
        @unlink($path);
    }
}
exit($status);
