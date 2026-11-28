-- How a device's Windows sensors reach it: WinRM (from any probe) or native WMI over COM and
-- DCOM (only from a probe that runs on Windows). Existing devices keep WinRM.
ALTER TABLE devices
    ADD COLUMN windows_transport text NOT NULL DEFAULT 'winrm'
        CHECK (windows_transport IN ('winrm', 'wmi'));
