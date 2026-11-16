<?php

/*
 * Copyright (C) 2026 Open Network Observatory contributors
 * SPDX-License-Identifier: Apache-2.0
 */

namespace OPNsense\ONO\Migrations;

use OPNsense\Base\BaseModelMigration;

/**
 * Plugin 0.1_4 and 0.1_5 held one Proxmox server in proxmox.url,
 * token_id, token_secret, ca, verify_tls and guest_agent. Move it into the
 * proxmox.servers.server list (unless the list already has that URL) and
 * clear the old fields.
 */
class M0_2_0 extends BaseModelMigration
{
    public function run($model)
    {
        $p = $model->proxmox;
        $url = trim((string)$p->url);
        if ($url === '') {
            return;
        }
        $known = false;
        foreach ($p->servers->server->iterateItems() as $server) {
            if (trim((string)$server->url) === $url) {
                $known = true;
                break;
            }
        }
        if (!$known) {
            $node = $p->servers->server->Add();
            $node->setNodes([
                'enabled' => '1',
                'description' => 'Proxmox',
                'url' => $url,
                'token_id' => (string)$p->token_id,
                'token_secret' => (string)$p->token_secret,
                'ca' => (string)$p->ca,
                'verify_tls' => (string)$p->verify_tls === '0' ? '0' : '1',
                'guest_agent' => (string)$p->guest_agent === '0' ? '0' : '1',
            ]);
        }
        foreach (['url', 'token_id', 'token_secret', 'ca'] as $field) {
            $p->$field = '';
        }
    }
}
