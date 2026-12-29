#!/usr/local/bin/php
<?php

/*
 * Copyright (C) 2026 Open Network Observatory contributors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Copy the certificate selected in Services: Network Observatory: Settings
 * (empty = the web GUI's certificate) from System: Trust into
 * /usr/local/etc/ono/ono-tls-cert.pem (with its CA chain) and
 * ono-tls-key.pem. ono.toml leaves [server] cert/key empty, so ONO reads
 * exactly these files; when nothing can be exported they are left alone and
 * the rc.d script creates a self-signed pair if none exists.
 *
 * Runs as root from service.sh before every start and restart, and hourly from
 * cron (ono_cron) so that ACME renewals reach ONO. Takes no arguments. Exit status 0 when exported or deliberately skipped.
 */

require_once 'script/load_phalcon.php';

use OPNsense\Core\Config;

const ONO_DIR = '/usr/local/etc/ono';
const ONO_GROUP = 'ono';

function ono_log($msg)
{
    echo "ono certificate: {$msg}\n";
}

function find_by_refid($list, $refid)
{
    if ($refid === '' || $list === null) {
        return null;
    }
    foreach ($list as $item) {
        if ((string)$item->refid === $refid) {
            return $item;
        }
    }
    return null;
}

function pem_of($node, $field)
{
    $pem = base64_decode((string)$node->$field, true);
    return ($pem === false || trim($pem) === '') ? null : trim($pem) . "\n";
}

/* Write atomically: temp file in the same directory, then rename. */
function write_file($path, $data, $mode)
{
    $tmp = $path . '.tmp.' . getmypid();
    $old = umask(077);
    $ok = file_put_contents($tmp, $data) === strlen($data);
    umask($old);
    if (!$ok || !chgrp($tmp, ONO_GROUP) || !chmod($tmp, $mode) || !rename($tmp, $path)) {
        @unlink($tmp);
        return false;
    }
    return true;
}

$config = Config::getInstance()->object();
$ono = isset($config->OPNsense->ONO) ? $config->OPNsense->ONO : null;
if ($ono === null || (string)$ono->general->enabled !== '1' || (string)$ono->general->tls === '0') {
    exit(0);
}

$refid = trim((string)$ono->general->certificate);
$source = 'selected certificate';
if ($refid === '') {
    $refid = isset($config->system->webgui) ? trim((string)$config->system->webgui->{'ssl-certref'}) : '';
    $source = 'web GUI certificate';
}

$cert = find_by_refid(isset($config->cert) ? $config->cert : null, $refid);
if ($cert === null) {
    ono_log("{$source} ({$refid}) not found, keeping the existing or self-signed one");
    exit(0);
}
$crt = pem_of($cert, 'crt');
$prv = pem_of($cert, 'prv');
if ($crt === null || $prv === null) {
    ono_log("\"{$cert->descr}\" has no certificate or private key, keeping the existing or self-signed one");
    exit(0);
}

/* Append the issuing CAs so browsers get the full chain (stops at loops). */
$chain = $crt;
$seen = [];
$caref = (string)$cert->caref;
while ($caref !== '' && !isset($seen[$caref])) {
    $seen[$caref] = true;
    $ca = find_by_refid(isset($config->ca) ? $config->ca : null, $caref);
    if ($ca === null || ($pem = pem_of($ca, 'crt')) === null) {
        break;
    }
    $chain .= $pem;
    $caref = (string)$ca->caref;
}

if (!is_dir(ONO_DIR)) {
    ono_log(ONO_DIR . ' does not exist');
    exit(1);
}
$certFile = ONO_DIR . '/ono-tls-cert.pem';
$keyFile = ONO_DIR . '/ono-tls-key.pem';
if (@file_get_contents($certFile) === $chain && @file_get_contents($keyFile) === $prv) {
    exit(0);
}
if (!write_file($keyFile, $prv, 0640) || !write_file($certFile, $chain, 0644)) {
    ono_log("could not write {$certFile} / {$keyFile}");
    exit(1);
}
ono_log("exported the {$source} \"{$cert->descr}\"");
exit(0);
