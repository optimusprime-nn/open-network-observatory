#!/usr/local/bin/php
<?php

/*
 * Copyright (C) 2026 Open Network Observatory contributors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Copy the authority selected under Services: Network Observatory: Settings:
 * Proxmox from System: Trust into /usr/local/etc/ono/proxmox-ca.pem, which
 * ono.toml names as [[proxmox.servers]] ca_file. Removes the file when no
 * authority is selected.
 *
 * Runs as root from service.sh before every start and restart. Takes no
 * arguments. Exit status 0 when exported, removed or nothing to do.
 */

require_once 'script/load_phalcon.php';

use OPNsense\Core\Config;

const ONO_DIR = '/usr/local/etc/ono';
const ONO_GROUP = 'ono';
const CA_FILE = ONO_DIR . '/proxmox-ca.pem';

function ono_log($msg)
{
    echo "ono proxmox authority: {$msg}\n";
}

$config = Config::getInstance()->object();
$ono = isset($config->OPNsense->ONO) ? $config->OPNsense->ONO : null;
$refid = ($ono !== null && isset($ono->proxmox)) ? trim((string)$ono->proxmox->ca) : '';
if ($refid === '') {
    if (file_exists(CA_FILE)) {
        @unlink(CA_FILE);
    }
    exit(0);
}

$pem = null;
if (isset($config->ca)) {
    foreach ($config->ca as $ca) {
        if ((string)$ca->refid === $refid) {
            $raw = base64_decode((string)$ca->crt, true);
            if ($raw !== false && trim($raw) !== '') {
                $pem = trim($raw) . "\n";
            }
            break;
        }
    }
}
if ($pem === null) {
    ono_log("authority {$refid} not found in System: Trust");
    exit(0);
}
if (!is_dir(ONO_DIR)) {
    ono_log(ONO_DIR . ' does not exist');
    exit(1);
}
if (@file_get_contents(CA_FILE) === $pem) {
    exit(0);
}
$tmp = CA_FILE . '.tmp.' . getmypid();
if (file_put_contents($tmp, $pem) !== strlen($pem) || !chgrp($tmp, ONO_GROUP)
    || !chmod($tmp, 0644) || !rename($tmp, CA_FILE)) {
    @unlink($tmp);
    ono_log('could not write ' . CA_FILE);
    exit(1);
}
ono_log('exported to ' . CA_FILE);
exit(0);
