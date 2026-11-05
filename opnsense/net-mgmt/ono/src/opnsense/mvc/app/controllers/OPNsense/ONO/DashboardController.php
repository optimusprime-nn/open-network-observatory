<?php

/*
 * Copyright (C) 2026 Open Network Observatory contributors
 * SPDX-License-Identifier: Apache-2.0
 */

namespace OPNsense\ONO;

use OPNsense\Base\IndexController;

/**
 * /ui/ono/dashboard
 */
class DashboardController extends IndexController
{
    public function indexAction()
    {
        $this->view->pick('OPNsense/ONO/dashboard');
    }
}
