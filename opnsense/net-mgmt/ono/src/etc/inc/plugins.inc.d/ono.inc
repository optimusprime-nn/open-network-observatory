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
 * Copy a renewed certificate (ACME) from System: Trust every hour. ONO
 * notices the new files and serves them without a restart.
 */
function ono_cron()
{
    // Always listed: enabling ONO does not rewrite the crontab. The script
    // does nothing while ONO or its HTTPS is off.
    $jobs = [];
    $jobs[]['autocron'] = ['/usr/local/sbin/configctl -d ono certificate', '17'];

    return $jobs;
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
