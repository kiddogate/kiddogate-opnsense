<?php

namespace OPNsense\KiddoGate;

use OPNsense\Base\IndexController as BaseIndexController;

class ProfilesController extends BaseIndexController
{
    public function indexAction()
    {
        $this->view->formDialogProfile = $this->getForm("dialogProfile");
        $this->view->formDialogDevice = $this->getForm("dialogDevice");
        $this->view->formDialogSchedule = $this->getForm("dialogSchedule");
        $this->view->formDialogService = $this->getForm("dialogService");
        $this->view->formDialogFeed = $this->getForm("dialogFeed");
        $this->view->pick('OPNsense/KiddoGate/profiles');
    }
}
