<?php

/*
 * Copyright (C) 2026 Open Network Observatory contributors
 * SPDX-License-Identifier: Apache-2.0
 */

namespace OPNsense\ONO;

use OPNsense\Base\IndexController;

/**
 * /ui/ono/settings
 */
class SettingsController extends IndexController
{
    public function indexAction()
    {
        $this->view->pick('OPNsense/ONO/settings');
        $this->view->generalForm = $this->getForm('general');
        $this->view->netflowForm = $this->getForm('netflow');
        $this->view->discoveryForm = $this->getForm('discovery');
        $this->view->snmpForm = $this->getForm('snmp');
        $this->view->proxmoxForm = $this->getForm('proxmox');
        $this->view->formDialogServer = $this->getForm('dialogServer');
        $this->view->vmwareForm = $this->getForm('vmware');
        $this->view->formDialogVmware = $this->getForm('dialogVmware');
        $this->view->storageForm = $this->getForm('storage');
        $this->view->alertsForm = $this->getForm('alerts');
    }
}
