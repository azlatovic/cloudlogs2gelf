#Requires -Version 7.2
<#
.SYNOPSIS
    Connects a Microsoft 365 tenant to cloudlogs2gelf.

.DESCRIPTION
    Install  Registers the app, adds this container's certificate, grants
             ActivityFeed.Read, and turns on the audit log if you agree.
             Safe to run again: it only adds what is missing.
    Check    Shows whether recent sign-in records contain the user, the IP
             address and the failure reason. Prints counts, never the values.
    Remove   Deletes the app registration. Leaves the audit log on.

    The script contains a public certificate and no secrets.

.EXAMPLE
    pwsh -ExecutionPolicy Bypass -File ./setup-m365.ps1

.EXAMPLE
    pwsh -File ./setup-m365.ps1 -DeviceCode
    For a server without a browser. Sign in from any other device.

.EXAMPLE
    pwsh -File ./setup-m365.ps1 -WhatIf
    Shows what would change, without changing it.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateSet('Install', 'Check', 'Remove', 'AuditLog')]
    [string]$Action = 'Install',

    # Tenant ID or domain. Use it if your account can sign in to more than one tenant.
    [string]$Tenant,

    [switch]$DeviceCode,

    # Leave the audit log setting alone.
    [switch]$SkipAuditLog
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

# Preview is handled here. Left on, the setting would also reach the Microsoft
# modules and stop them from connecting.
$Preview = [bool]$WhatIfPreference
$WhatIfPreference = $false

$AppName = 'cloudlogs2gelf'
$AppTag = 'cloudlogs2gelf'
$Certificate = '@@CERTIFICATE@@'
$Thumbprint = '@@THUMBPRINT@@'
$ScriptVersion = '@@VERSION@@'
$ManagementApi = 'c5393580-f805-4401-95e8-94b7a6ef2fc2'  # Office 365 Management APIs
$Permission = 'ActivityFeed.Read'
$Graph = 'https://graph.microsoft.com/v1.0'

function Confirm-Answer([string]$Question) {
    (Read-Host "$Question [y/N]") -match '^\s*(y|yes|d|da)\s*$'
}

function Approve-Change([string]$Target, [string]$Change) {
    if ($Preview) { Write-Host "  Would do: $Change ($Target)" -ForegroundColor Yellow }
    -not $Preview
}

function Install-RequiredModule([string]$Name, [version]$Minimum) {
    $found = Get-Module -ListAvailable -Name $Name | Where-Object Version -GE $Minimum
    if ($found) { return }
    if (-not (Confirm-Answer "The PowerShell module $Name is needed. Install it for your user?")) {
        throw "The module $Name is required."
    }
    Install-Module -Name $Name -MinimumVersion $Minimum -Scope CurrentUser -Force -AllowClobber -Confirm:$false
}

function Invoke-Graph([string]$Method, [string]$Path, $Body) {
    $call = @{ Method = $Method; Uri = "$Graph$Path"; OutputType = 'HashTable' }
    if ($null -ne $Body) {
        $call.Body = $Body | ConvertTo-Json -Depth 10 -Compress
        $call.ContentType = 'application/json'
    }
    Invoke-MgGraphRequest @call
}

function Invoke-WithRetry([scriptblock]$Block, [string]$What) {
    # New objects take a while to appear everywhere in Entra ID.
    for ($try = 1; ; $try++) {
        try { return & $Block }
        catch {
            if ($try -ge 8 -or "$_" -match 'Forbidden|Authorization_RequestDenied') { throw }
            Write-Host "  Waiting for Entra ID ($What)..."
            Start-Sleep -Seconds ([Math]::Min(3 * $try, 15))
        }
    }
}

function Connect-Tenant {
    Install-RequiredModule 'Microsoft.Graph.Authentication' '2.0.0'
    Import-Module Microsoft.Graph.Authentication
    $options = @{
        Scopes       = 'Application.ReadWrite.All', 'AppRoleAssignment.ReadWrite.All', 'Organization.Read.All'
        ContextScope = 'Process'
        NoWelcome    = $true
    }
    if ($Tenant) { $options.TenantId = $Tenant }
    if ($DeviceCode) { $options.UseDeviceCode = $true }
    Write-Host 'Sign in as a Global Administrator of the tenant.'
    Connect-MgGraph @options

    $organization = (Invoke-Graph GET '/organization?$select=id,displayName,verifiedDomains').value | Select-Object -First 1
    $domain = ($organization.verifiedDomains | Where-Object { $_.isDefault } | Select-Object -First 1).name
    Write-Host ''
    Write-Host "Tenant: $($organization.displayName) ($domain)" -ForegroundColor Cyan
    if (-not (Confirm-Answer 'Is this the right tenant?')) { throw 'Stopped. Nothing was changed.' }
    [pscustomobject]@{ Id = $organization.id; Domain = $domain }
}

function Find-App {
    $filter = [uri]::EscapeDataString("displayName eq '$AppName'")
    $all = @((Invoke-Graph GET "/applications?`$filter=$filter&`$select=id,appId,displayName,tags").value)
    $ours = @($all | Where-Object { $_.tags -contains $AppTag })
    if ($ours.Count -gt 1) { throw "More than one app is named $AppName. Remove the extra ones first." }
    if ($all.Count -gt $ours.Count) {
        throw "Another app is already named $AppName and was not created by this script. Rename or remove it first."
    }
    if ($ours.Count -eq 1) { return $ours[0] }
}

function Get-ServicePrincipal([string]$AppId) {
    $filter = [uri]::EscapeDataString("appId eq '$AppId'")
    $found = @((Invoke-Graph GET "/servicePrincipals?`$filter=$filter").value)
    if ($found.Count) { return $found[0] }
}

function Get-OrAddServicePrincipal([string]$AppId, [string]$Label) {
    $existing = Get-ServicePrincipal $AppId
    if ($existing) { return $existing }
    if ((Approve-Change $Label 'Create service principal')) {
        return Invoke-WithRetry { Invoke-Graph POST '/servicePrincipals' @{ appId = $AppId } } 'service principal'
    }
}

function Add-Certificate($App) {
    $keys = @((Invoke-Graph GET "/applications/$($App.id)?`$select=id,keyCredentials").keyCredentials | Where-Object { $_ })
    if ($keys | Where-Object { $_.key -eq $Certificate }) {
        Write-Host '  Certificate is already present.'
        return
    }
    if (-not (Approve-Change $AppName "Add certificate $Thumbprint")) { return }
    # The list is replaced as a whole, so the existing certificates go back in.
    $list = @(foreach ($key in $keys) {
            $copy = @{}
            foreach ($name in $key.Keys) { if ($null -ne $key[$name]) { $copy[$name] = $key[$name] } }
            $copy
        }) + @(New-KeyCredential)
    Invoke-Graph PATCH "/applications/$($App.id)" @{ keyCredentials = @($list) } | Out-Null
    Write-Host '  Certificate added.'
}

function New-KeyCredential {
    @{
        type        = 'AsymmetricX509Cert'
        usage       = 'Verify'
        key         = $Certificate
        displayName = "CN=$AppName"
    }
}

function Install-App {
    $organization = Connect-Tenant

    Write-Host ''
    Write-Host 'App registration'
    $api = Get-OrAddServicePrincipal $ManagementApi 'Office 365 Management APIs'
    if (-not $api) {
        Write-Host '  The rest cannot be previewed until this service principal exists.'
        return
    }
    $role = $api.appRoles | Where-Object {
        $_.value -eq $Permission -and $_.allowedMemberTypes -contains 'Application'
    } | Select-Object -First 1
    if (-not $role) { throw "The permission $Permission was not found in this tenant." }

    $app = Find-App
    if ($app) {
        Write-Host '  App already exists.'
        Add-Certificate $app
    }
    elseif ((Approve-Change $AppName 'Create app registration with certificate')) {
        $app = Invoke-Graph POST '/applications' @{
            displayName            = $AppName
            signInAudience         = 'AzureADMyOrg'
            tags                   = @($AppTag)
            keyCredentials         = @(New-KeyCredential)
            requiredResourceAccess = @(@{
                    resourceAppId  = $ManagementApi
                    resourceAccess = @(@{ id = $role.id; type = 'Role' })
                })
        }
        Write-Host '  App created, with the certificate.'
    }

    if ($app) {
        $principal = Get-OrAddServicePrincipal $app.appId $AppName
        if ($principal) {
            $path = "/servicePrincipals/$($principal.id)/appRoleAssignments"
            $granted = @((Invoke-WithRetry { Invoke-Graph GET $path } 'permissions').value)
            $others = @($granted | Where-Object { $_.appRoleId -ne $role.id })
            if ($granted | Where-Object { $_.appRoleId -eq $role.id }) {
                Write-Host "  $Permission is already granted."
            }
            elseif ((Approve-Change $AppName "Grant $Permission")) {
                Invoke-WithRetry {
                    Invoke-Graph POST $path @{
                        principalId = $principal.id; resourceId = $api.id; appRoleId = $role.id
                    }
                } 'permission' | Out-Null
                Write-Host "  $Permission granted."
            }
            if ($others.Count) {
                Write-Warning "The app also has $($others.Count) other permission(s). cloudlogs2gelf does not need them."
            }
        }
    }
    Disconnect-MgGraph | Out-Null

    if (-not $SkipAuditLog) { Invoke-Separately 'AuditLog' $organization.Domain }

    if ($app) {
        Write-Host ''
        Write-Host 'Enter these in cloudlogs2gelf, step 3:' -ForegroundColor Green
        Write-Host "  Tenant ID: $($organization.Id)"
        Write-Host "  Client ID: $($app.appId)"
    }
}

function Remove-App {
    Connect-Tenant | Out-Null
    $app = Find-App
    if (-not $app) { Write-Host 'The app does not exist. Nothing to remove.'; return }
    if ((Approve-Change "$AppName ($($app.appId))" 'Delete app registration')) {
        if (-not (Confirm-Answer "Delete the app ${AppName}? cloudlogs2gelf will stop receiving events.")) { return }
        Invoke-Graph DELETE "/applications/$($app.id)" | Out-Null
        Write-Host 'App deleted. The audit log was left on.'
    }
    Disconnect-MgGraph | Out-Null
}

function Invoke-Separately([string]$Name, [string]$Domain) {
    # The Graph and Exchange modules can clash in one session, so Exchange gets its own.
    $arguments = @('-NoProfile')
    if ($IsWindows) { $arguments += '-ExecutionPolicy', 'Bypass' }
    $arguments += '-File', $PSCommandPath, '-Action', $Name, '-Tenant', $Domain
    if ($DeviceCode) { $arguments += '-DeviceCode' }
    if ($Preview) { $arguments += '-WhatIf' }
    & (Get-Process -Id $PID).Path @arguments
    if ($LASTEXITCODE) {
        Write-Warning 'The audit log step did not finish. Run the script again with -Action AuditLog.'
    }
}

function Connect-Exchange {
    Install-RequiredModule 'ExchangeOnlineManagement' '3.0.0'
    Import-Module ExchangeOnlineManagement
    $options = @{ ShowBanner = $false }
    if ($DeviceCode) { $options.Device = $true }
    Write-Host ''
    Write-Host 'Sign in once more, this time to Exchange Online.'
    Connect-ExchangeOnline @options

    if ($Tenant -match '\.') {
        $domains = @(Get-AcceptedDomain | ForEach-Object { "$($_.DomainName)" })
        if ($domains -notcontains $Tenant) { throw "You signed in to a different tenant than $Tenant." }
    }
}

function Test-AuditLog { [bool](Get-AdminAuditLogConfig).UnifiedAuditLogIngestionEnabled }

function Enable-AuditLog {
    Connect-Exchange
    Write-Host ''
    Write-Host 'Audit log'
    if (Test-AuditLog) { Write-Host '  Already on.'; return }
    if (-not (Approve-Change 'Tenant' 'Turn on the audit log')) { return }
    if (-not (Confirm-Answer 'The audit log is off. Turn it on?')) {
        Write-Warning 'cloudlogs2gelf receives nothing while the audit log is off.'
        return
    }
    try { Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $true }
    catch {
        if ("$_" -notmatch 'Enable-OrganizationCustomization') { throw }
        Write-Host '  This tenant needs Enable-OrganizationCustomization first.'
        if (-not (Confirm-Answer 'Run it now? It is a one-time change that cannot be undone.')) { return }
        Enable-OrganizationCustomization
        Write-Host '  Done. It can take a while to apply. Run the script again later with -Action AuditLog.'
        return
    }
    Write-Host '  Turned on. It can take up to 60 minutes to apply, and hours until records appear.'
}

function Test-SignInRecord {
    Connect-Exchange
    Write-Host ''
    if (-not (Test-AuditLog)) { Write-Warning 'The audit log is off, so there is nothing to check.'; return }
    $now = [DateTime]::UtcNow
    $records = @(Search-UnifiedAuditLog -StartDate $now.AddDays(-3) -EndDate $now -Operations UserLoggedIn, UserLoginFailed -ResultSize 500)
    if (-not $records.Count) {
        Write-Host 'No sign-in records in the last 3 days. Sign in with a test user, wait a few hours, and try again.'
        return
    }
    Write-Host 'Sign-in records from the last 3 days (at most 500):'
    foreach ($operation in 'UserLoggedIn', 'UserLoginFailed') {
        $events = @($records | Where-Object Operations -EQ $operation | ForEach-Object {
                $_.AuditData | ConvertFrom-Json -AsHashtable
            })
        Write-Host "  ${operation}: $($events.Count)"
        Write-Host "    with user:           $(@($events | Where-Object { $_['UserId'] }).Count)"
        Write-Host "    with IP address:     $(@($events | Where-Object { $_['ClientIP'] -or $_['ActorIpAddress'] }).Count)"
        if ($operation -eq 'UserLoginFailed') {
            Write-Host "    with failure reason: $(@($events | Where-Object { $_['LogonError'] }).Count)"
        }
    }
}

Write-Host "cloudlogs2gelf setup $ScriptVersion"
try {
    switch ($Action) {
        'Install' { Install-App }
        'Remove' { Remove-App }
        'AuditLog' { try { Enable-AuditLog } finally { Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue } }
        'Check' { try { Test-SignInRecord } finally { Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue } }
    }
}
catch {
    Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
