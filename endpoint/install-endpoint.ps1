<#
.SYNOPSIS
  PerimeterWatch - Windows victim endpoint setup (Windows 10/11 evaluation VM, 10.10.10.10).
  Installs Sysmon (sysmon-modular config), enables PowerShell logging, installs and enrols
  the Wazuh agent, and adds the Sysmon + PowerShell channels to agent log collection.

.NOTES
  Run in an elevated PowerShell. TAKE A VMWARE SNAPSHOT FIRST ("clean-baseline").
  Velociraptor is installed separately from the MSI you repack on the SecOps server
  (docs/04-secops-server.md, "Velociraptor").
#>
[CmdletBinding()]
param(
  [string]$WazuhManager = "10.10.20.10",
  [string]$WazuhVersion = "4.9.2-1",
  [string]$AgentName    = $env:COMPUTERNAME
)
$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$work = "C:\PerimeterWatch"
New-Item -ItemType Directory -Force -Path $work | Out-Null

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
      [Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Run this script as Administrator." }

# --- 1. Sysmon ---------------------------------------------------------------
Write-Host "[1/4] Installing Sysmon with sysmon-modular config"
Invoke-WebRequest "https://download.sysinternals.com/files/Sysmon.zip" -OutFile "$work\Sysmon.zip" -UseBasicParsing
Expand-Archive "$work\Sysmon.zip" -DestinationPath "$work\Sysmon" -Force
Invoke-WebRequest "https://raw.githubusercontent.com/olafhartong/sysmon-modular/master/sysmonconfig.xml" `
  -OutFile "$work\sysmonconfig.xml" -UseBasicParsing
$sysmon = "$work\Sysmon\Sysmon64.exe"
if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) {
  & $sysmon -c "$work\sysmonconfig.xml"
} else {
  & $sysmon -accepteula -i "$work\sysmonconfig.xml"
}

# --- 2. PowerShell logging ---------------------------------------------------
Write-Host "[2/4] Enabling PowerShell script block and module logging"
$psBase = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell"
New-Item -Path "$psBase\ScriptBlockLogging" -Force | Out-Null
Set-ItemProperty -Path "$psBase\ScriptBlockLogging" -Name EnableScriptBlockLogging -Value 1
New-Item -Path "$psBase\ModuleLogging\ModuleNames" -Force | Out-Null
Set-ItemProperty -Path "$psBase\ModuleLogging" -Name EnableModuleLogging -Value 1
Set-ItemProperty -Path "$psBase\ModuleLogging\ModuleNames" -Name "*" -Value "*"

# --- 3. Wazuh agent ----------------------------------------------------------
Write-Host "[3/4] Installing Wazuh agent $WazuhVersion -> $WazuhManager"
$msi = "$work\wazuh-agent.msi"
Invoke-WebRequest "https://packages.wazuh.com/4.x/windows/wazuh-agent-$WazuhVersion.msi" -OutFile $msi -UseBasicParsing
Start-Process msiexec.exe -Wait -ArgumentList "/i `"$msi`" /q WAZUH_MANAGER=$WazuhManager WAZUH_AGENT_NAME=$AgentName WAZUH_AGENT_GROUP=default"

# --- 4. Collect Sysmon + PowerShell channels ----------------------------------
Write-Host "[4/4] Adding Sysmon and PowerShell channels to the agent config"
$conf = "${env:ProgramFiles(x86)}\ossec-agent\ossec.conf"
$xml  = Get-Content $conf -Raw
if ($xml -notmatch "Microsoft-Windows-Sysmon/Operational") {
  $block = @"
  <!-- PerimeterWatch -->
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <localfile>
    <location>Microsoft-Windows-PowerShell/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
"@
  $idx = $xml.LastIndexOf("</ossec_config>")
  $xml = $xml.Substring(0, $idx) + $block + "`r`n" + $xml.Substring($idx)
  Set-Content -Path $conf -Value $xml -Encoding UTF8
}
Restart-Service WazuhSvc
Start-Sleep 5
Get-Service Sysmon64, WazuhSvc | Format-Table Name, Status

Write-Host "`nDone. Confirm the agent shows as Active in the Wazuh dashboard (Agents)."
Write-Host "Optional: Atomic Red Team for extra coverage testing ->"
Write-Host "  IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing); Install-AtomicRedTeam -getAtomics"
