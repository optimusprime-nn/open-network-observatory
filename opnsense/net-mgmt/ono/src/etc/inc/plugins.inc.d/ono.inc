<?php

/*
 * Copyright (C) 2026 Open Network Observatory contributors
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Register the ONO daemon with the OPNsense service overview and widgets.
 */
function ono_services()
{
    $services = [];
    $mdl = new \OPNsense\ONO\General();

    if ((string)$mdl->general->enabled == '1') {
        $services[] = [
            'description' => gettext('Network Observatory'),
            'configd' => [
                'restart' => ['ono restart'],
                'start' => ['ono start'],
                'stop' => ['ono stop'],
            ],
            'name' => 'ono',
            // daemon(8) supervisor pid written by /usr/local/etc/rc.d/ono
            'pidfile' => '/var/run/ono.pid',
        ];
    }

    return $services;
}

/**
 * Offer the settings for HA configuration sync.
 */
function ono_xmlrpc_sync()
{
    return [[
        'description' => gettext('Network Observatory'),
        'section' => 'OPNsense.ONO',
        'id' => 'ono',
        'services' => ['ono'],
    ]];
}
