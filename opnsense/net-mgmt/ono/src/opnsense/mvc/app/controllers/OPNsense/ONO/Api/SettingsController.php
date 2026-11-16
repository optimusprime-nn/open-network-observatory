<?php

/*
 * Copyright (C) 2026 Open Network Observatory contributors
 * SPDX-License-Identifier: Apache-2.0
 */

namespace OPNsense\ONO\Api;

use OPNsense\Base\ApiMutableModelControllerBase;

/**
 * GET  /api/ono/settings/get
 * POST /api/ono/settings/set   (payload {"ono": {...}})
 *
 * Proxmox VE servers (proxmox.servers.server):
 * GET|POST /api/ono/settings/search_server
 * GET      /api/ono/settings/get_server/{uuid}
 * POST     /api/ono/settings/add_server       (payload {"server": {...}})
 * POST     /api/ono/settings/set_server/{uuid}
 * POST     /api/ono/settings/del_server/{uuid}
 * POST     /api/ono/settings/toggle_server/{uuid}[/{enabled}]
 */
class SettingsController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'ono';
    protected static $internalModelClass = 'OPNsense\ONO\General';

    public function searchServerAction()
    {
        return $this->searchBase('proxmox.servers.server', ['enabled', 'description', 'url', 'token_id']);
    }

    public function getServerAction($uuid = null)
    {
        return $this->getBase('server', 'proxmox.servers.server', $uuid);
    }

    public function addServerAction()
    {
        return $this->addBase('server', 'proxmox.servers.server');
    }

    public function setServerAction($uuid)
    {
        return $this->setBase('server', 'proxmox.servers.server', $uuid);
    }

    public function delServerAction($uuid)
    {
        return $this->delBase('proxmox.servers.server', $uuid);
    }

    public function toggleServerAction($uuid, $enabled = null)
    {
        return $this->toggleBase('proxmox.servers.server', $uuid, $enabled);
    }
}
