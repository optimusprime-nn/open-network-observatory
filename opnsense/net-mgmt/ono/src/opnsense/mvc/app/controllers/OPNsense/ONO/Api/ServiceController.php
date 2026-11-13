<?php

/*
 * Copyright (C) 2026 Open Network Observatory contributors
 * SPDX-License-Identifier: Apache-2.0
 */

namespace OPNsense\ONO\Api;

use OPNsense\Base\ApiMutableServiceControllerBase;
use OPNsense\Core\Backend;

/**
 * Inherited (configd "ono <action>"):
 *   POST /api/ono/service/start|stop|restart|reconfigure
 *   GET  /api/ono/service/status
 * Added here:
 *   POST /api/ono/service/check     configd "ono check" (ono check-config)
 *   GET  /api/ono/service/health    daemon GET /api/v1/health, fetched by the firewall
 *   GET  /api/ono/service/stats     daemon GET /api/v1/stats (token sent server-side)
 *   GET  /api/ono/service/endpoint  where a browser can reach the ONO web UI
 *   GET  /api/ono/service/version   configd "ono version" (installed plugin version)
 */
class ServiceController extends ApiMutableServiceControllerBase
{
    protected static $internalServiceClass = '\OPNsense\ONO\General';
    protected static $internalServiceTemplate = 'OPNsense/ONO';
    protected static $internalServiceEnabled = 'general.enabled';
    protected static $internalServiceName = 'ono';

    /**
     * Run "ono check-config" against the generated ono.toml.
     */
    public function checkAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'output' => ''];
        }
        $output = trim((new Backend())->configdRun('ono check'));
        $lines = explode("\n", $output);
        return [
            'status' => trim($lines[0]) === 'OK' ? 'ok' : 'failed',
            'output' => $output,
        ];
    }

    /**
     * The installed os-ono package version; null when pkg does not know it.
     */
    public function versionAction()
    {
        $version = trim((new Backend())->configdRun('ono version'));
        return ['plugin' => $version !== '' ? $version : null];
    }

    public function healthAction()
    {
        return $this->daemonGet('/api/v1/health', false);
    }

    public function statsAction()
    {
        return $this->daemonGet('/api/v1/stats', true);
    }

    /**
     * Describe where the daemon listens so the dashboard page can decide
     * whether the browser can reach it directly.
     */
    public function endpointAction()
    {
        $general = $this->getModel()->general;
        $address = trim((string)$general->listen_address);
        if ($address === '0.0.0.0' || $address === '::') {
            $mode = 'any';
        } elseif (\OPNsense\ONO\General::isLoopback($address)) {
            $mode = 'loopback';
        } else {
            $mode = 'address';
        }
        return [
            'mode' => $mode,
            'address' => $address,
            'port' => (int)(string)$general->listen_port,
            'token_set' => trim((string)$general->token) !== '',
            'tls' => (string)$general->tls === '1',
            'enabled' => (string)$general->enabled === '1',
        ];
    }

    /**
     * GET a daemon API path from the firewall itself.
     *
     * @param string $path API path, a fixed literal from this class
     * @param bool $auth send the configured bearer token
     * @return array
     */
    private function daemonGet($path, $auth)
    {
        $general = $this->getModel()->general;
        $address = trim((string)$general->listen_address);
        if ($address === '0.0.0.0' || $address === '') {
            $address = '127.0.0.1';
        } elseif ($address === '::') {
            $address = '::1';
        }
        $host = strpos($address, ':') !== false ? '[' . $address . ']' : $address;
        $tls = (string)$general->tls === '1';
        $url = sprintf('%s://%s:%d%s', $tls ? 'https' : 'http', $host, (int)(string)$general->listen_port, $path);

        $result = ['reachable' => false, 'http_status' => null, 'url' => $url, 'data' => null, 'error' => null];
        if (!function_exists('curl_init')) {
            $result['error'] = 'PHP curl extension not available';
            return $result;
        }

        $headers = ['Accept: application/json'];
        $token = trim((string)$general->token);
        if ($auth && $token !== '') {
            $headers[] = 'Authorization: Bearer ' . $token;
        }

        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => 2,
            CURLOPT_TIMEOUT => 4,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            // The daemon's certificate is self-signed and this request never
            // leaves the firewall (loopback or its own address).
            CURLOPT_SSL_VERIFYPEER => false,
            CURLOPT_SSL_VERIFYHOST => 0,
            CURLOPT_HTTPHEADER => $headers,
        ]);
        $body = curl_exec($ch);
        if ($body === false) {
            $result['error'] = curl_error($ch);
        } else {
            $result['reachable'] = true;
            $result['http_status'] = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
            $decoded = json_decode($body, true);
            if (is_array($decoded)) {
                $result['data'] = $decoded;
            } else {
                $result['error'] = 'response is not JSON';
            }
        }
        curl_close($ch);
        return $result;
    }
}
