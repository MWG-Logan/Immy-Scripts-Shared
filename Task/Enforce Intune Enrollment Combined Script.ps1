<#
Enforce Intune Enrollment

Combined script (metascript) for an ImmyBot maintenance task. Create the task with
"Use script param block" enabled, and use this script for Test, Get and Set.

Requires the Set-ScheduledTask function script from this repository (with -Scope support),
and an Azure tenant bound to the Immy tenant ($AzureTenantId).

EnrollmentMode
  EntraJoined (default)  The PC must be Entra joined to the tenant bound in Immy. Enrolls
                         through MDM auto-enrollment. Throws on PCs that are not joined.
  EntraJoinedOrDEM       Joined PCs are handled as above. PCs that are not joined are enrolled
                         MDM-only (no Entra join or registration) with a device enrollment
                         manager (DEM) account, through Windows' RegisterDeviceWithManagement
                         API. Intune lists them as company-owned, enrollment type
                         "deviceEnrollmentManager", and the PC stays unjoined. Intune still
                         creates an Entra device record for it (a record, not a join).
  NotEnrolled            Removes the MDM enrollment from a PC that is not joined, through
                         Windows' UnregisterDeviceWithManagement API (the same as Disconnect
                         in Settings). For offboarding, or before moving a PC to another
                         tenant. Policies delivered by Intune go with it. Refuses Entra-joined
                         PCs. Does not delete the device record in Intune or Entra.

TEST passes only when this PC is really enrolled in Intune:
  - an enrollment key with ProviderID "MS DM Server" and EnrollmentState 1 (enrolled), and
  - an unexpired Intune MDM device certificate, in the machine store or the SYSTEM account's
    personal store (user-driven enrollments keep it there; everything here runs as SYSTEM).
The registry policy values are NOT part of the test. They are only a means to enroll.
An enrollment key in any other state is a failed or half-removed enrollment. It does not
count as enrolled, and NotEnrolled still removes it.
In NotEnrolled mode the test passes when no "MS DM Server" enrollment key exists, in any state.

SET for a joined PC that is not enrolled:
  1. Writes the auto-enroll policy values and MDM URLs.
  2. Registers a SYSTEM scheduled task that runs the enroller at every logon,
     so enrollment does not depend on when an Immy session happens to run.
  3. If an Entra user with a PRT is signed in right now, runs the enroller immediately,
     waits up to 5 minutes, and throws with the MDM event log errors if it did not enroll.
  4. If nobody suitable is signed in, warns "pending next logon". The test stays false
     until the PC has actually enrolled.

SET for an unjoined PC in EntraJoinedOrDEM mode:
  1. Gets an access token for the Microsoft Intune Enrollment service as the DEM account.
  2. Calls RegisterDeviceWithManagement as SYSTEM with that token.
  3. Waits up to 3 minutes for the enrollment, and throws with the MDM event log errors
     if it did not appear.

DEM ACCOUNT (EntraJoinedOrDEM only)
  * A dedicated, non-admin user in the customer tenant, added under
    Intune > Devices > Enrollment > Device enrollment managers.
  * The account needs an Intune USER license. Intune device licenses do not cover it:
    Intune refuses to add an unlicensed user as a DEM, and an unlicensed user's enrollment
    fails with the server fault "UserLicense" (0x80180018).
  * Microsoft's DEM documentation lists provisioning packages, Company Portal and Entra join
    as the DEM enrollment methods for Windows. MDM-only enrollment through this API is not
    on that list.

DEM CREDENTIALS, one of:
  OAuth2            One-time consent as the DEM account. MFA happens at consent, so this works
                    with security defaults on. Preferred.
                    The consent app's registration must list the "Microsoft Intune Enrollment"
                    API (delegated permission AppleDeviceInfo.ReadWrite, the only one that API
                    publishes). Without it Entra returns AADSTS650057. ImmyBot's default app
                    registration does not list it, so select a custom app registration on the
                    OAuthInfo parameter.
  UsernamePassword  Resource owner password sign-in. Fails when MFA is enforced on the
                    account. The author has not verified this option end to end.

SECRETS: the script never writes the access token or password to output, disk or a command
line. It logs only the token's upn, tid, aud, appid, scp and exp claims. The token reaches
the PC as a $using: variable, which keeps it out of the logged script block text.

THROWS when the PC is joined to a different tenant than the one bound to this Immy tenant,
when a DEM account or an existing MDM-only enrollment belongs to another tenant, and, in
EntraJoined mode, when the PC is not Entra-joined.
#>
[CmdletBinding(DefaultParameterSetName = 'OAuth2')]
param()

dynamicparam {
    # Microsoft Intune Enrollment first-party resource. The consent app's registration must
    # list this API (delegated AppleDeviceInfo.ReadWrite, the only scope it publishes), or
    # Entra returns AADSTS650057. ImmyBot's default app does not list it; use a custom one.
    $IntuneEnrollmentScope = 'd4ebce55-015a-49b5-a083-c84d1797ae8c/.default'

    New-ParameterCollection @(
        New-RadioParameter -Name 'EnrollmentMode' -ValidValues 'EntraJoined', 'EntraJoinedOrDEM', 'NotEnrolled' -DefaultValue 'EntraJoined' -Ordered -HelpMessage @'
**EntraJoined**: PC must be Entra joined to this tenant.
**EntraJoinedOrDEM**: joined PCs as above; unjoined PCs are enrolled MDM-only with a device enrollment manager account and land as Corporate.
**NotEnrolled**: removes the MDM enrollment from an unjoined PC (offboarding, or before moving it to another tenant). Policies delivered by Intune are removed with it. Refuses Entra-joined PCs. Does not delete the device record in Intune or Entra.
'@

        if ($EnrollmentMode -eq 'EntraJoinedOrDEM') {
            New-HelpText -Name 'DEMInstructions' -HelpMessage @'
DEM account for unjoined PCs
---
* Create a dedicated user in the customer tenant (ex. enroll@contoso.onmicrosoft.com). **Not** an admin.
* Intune > Devices > Enrollment > Device enrollment managers: add the user.
* Assign the user an Intune **user** license. Intune device licenses do not cover the DEM account itself.
* Prefer **OAuth2** consent: sign in once as the DEM user. MFA is satisfied at consent, so security defaults can stay on.
* OAuth2 needs a custom app registration that lists the **Microsoft Intune Enrollment** API (delegated AppleDeviceInfo.ReadWrite). Select it on the OAuthInfo parameter.
* UsernamePassword only works where MFA is not enforced on this account.
'@
            New-MsGraphOAuthConsentParameter -Name 'OAuthInfo' -Mandatory -ParameterSetName 'OAuth2' -Scope @(
                $IntuneEnrollmentScope
                'offline_access'
                'openid'
                'profile'
            ) -ExtraQueryParameters @{ prompt = 'select_account' } -HelpMessage 'Sign in as the device enrollment manager account in the target tenant'

            New-Parameter -Name 'DEMUsername' -Type 'String' -Mandatory -ParameterSetName 'UsernamePassword' -ValidatePattern '\S+@\S+\.\S+' -ValidatePatternErrorMessage 'Username must be in UPN format, ex. user@domain.com'
            New-PasswordParameter -Name 'DEMPassword' -Mandatory -ParameterSetName 'UsernamePassword' -HelpMessage 'Sign in to this account in a private window first to confirm no password change or MFA prompt is pending'
        }
    )
}

process {
    $TaskName = 'Intune Auto-Enroll at Logon'
    $TaskDesc = 'Runs the MDM auto-enroller as SYSTEM at each logon until this PC is enrolled in Intune. Managed by ImmyBot.'
    $MdmDiscoveryUrl = 'https://enrollment.manage.microsoft.com/enrollmentserver/discovery.svc'

    if ([string]::IsNullOrWhiteSpace($AzureTenantId)) {
        throw "No Azure tenant is bound to this Immy tenant (`$AzureTenantId is empty). Bind it before running this task."
    }

    # ---------------------------------------------------------------- shared state read
    function Get-IntuneEnrollmentState {
        Invoke-ImmyCommand {
            $joinKey = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo' -ErrorAction SilentlyContinue | Select-Object -First 1
            $joinTenantId = $null
            if ($joinKey) { $joinTenantId = (Get-ItemProperty -Path $joinKey.PSPath).TenantId }

            $enrollmentList = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Enrollments' -ErrorAction SilentlyContinue |
                ForEach-Object { Get-ItemProperty -Path $_.PSPath } |
                Where-Object { $_.ProviderID -eq 'MS DM Server' } |
                ForEach-Object {
                    [pscustomobject]@{
                        EnrollmentId    = $_.PSChildName
                        Upn             = $_.UPN
                        AADTenantID     = $_.AADTenantID
                        EnrollmentType  = $_.EnrollmentType
                        EnrollmentState = $_.EnrollmentState
                    }
                })

            $cert = Get-ChildItem 'Cert:\LocalMachine\My', 'Cert:\CurrentUser\My' -ErrorAction SilentlyContinue |
                Where-Object { $_.Issuer -like '*Microsoft Intune MDM Device CA*' -and $_.NotAfter -gt (Get-Date) } |
                Sort-Object NotAfter -Descending |
                Select-Object -First 1

            # EnrollmentState 1 = enrolled. Any other value is an enrollment that failed or was
            # only partly removed; its key can outlive it next to a still-valid certificate.
            $first = $enrollmentList | Where-Object { $_.EnrollmentState -eq 1 } | Select-Object -First 1
            $certExpires = $null
            if ($cert) { $certExpires = $cert.NotAfter.ToString('s') }

            [pscustomobject]@{
                JoinTenantId   = $joinTenantId
                # Nested objects may not survive the agent round trip intact; ship the list as JSON.
                EnrollmentsJson = (ConvertTo-Json -InputObject @($enrollmentList) -Depth 3 -Compress)
                EnrollmentId   = $first.EnrollmentId
                EnrollmentUpn  = $first.Upn
                MdmCertExpires = $certExpires
                Enrolled       = [bool]($first -and $cert)
            }
        }
    }

    $State = Get-IntuneEnrollmentState
    if (-not $State) {
        throw "Could not read the enrollment state from this PC (the agent connection failed). Nothing was changed; this is not a verdict on enrollment."
    }

    $IsJoined = -not [string]::IsNullOrWhiteSpace($State.JoinTenantId)
    if ($IsJoined -and $State.JoinTenantId -ne $AzureTenantId) {
        throw "Tenant mismatch: this PC is joined to Entra tenant $($State.JoinTenantId), but this Immy tenant is bound to $AzureTenantId. Not touching it."
    }

    if ($EnrollmentMode -eq 'NotEnrolled') {
        if ($IsJoined) {
            throw 'NotEnrolled only handles PCs that are not Entra-joined. A joined PC re-enrolls automatically; retire it from Intune or change its join instead.'
        }
        $Path = 'Remove'
    } elseif ($IsJoined) {
        $Path = 'Joined'
    } elseif ($EnrollmentMode -eq 'EntraJoinedOrDEM') {
        $Path = 'DEM'
    } else {
        throw "This PC is not Entra-joined (no CloudDomainJoin\JoinInfo). It cannot auto-enroll in Intune. Fix the join first, or deploy with EnrollmentMode = EntraJoinedOrDEM."
    }
    Write-Host "EnrollmentMode: $EnrollmentMode. Path for this PC: $Path."

    # ================================================================ JOINED PATH
    $EnrollerScript = {
        $enrolled = Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Enrollments' -ErrorAction SilentlyContinue |
            ForEach-Object { Get-ItemProperty -Path $_.PSPath } |
            Where-Object { $_.ProviderID -eq 'MS DM Server' -and $_.EnrollmentState -eq 1 }
        $cert = Get-ChildItem 'Cert:\LocalMachine\My', 'Cert:\CurrentUser\My' -ErrorAction SilentlyContinue |
            Where-Object { $_.Issuer -like '*Microsoft Intune MDM Device CA*' -and $_.NotAfter -gt (Get-Date) }
        # Same test as Get-IntuneEnrollmentState: enrolled key AND unexpired certificate
        if ($enrolled -and $cert) { exit 0 }
        # Give the logon time to finish so the user's Entra token is available
        Start-Sleep -Seconds 60
        & "$env:windir\System32\deviceenroller.exe" /c /AutoEnrollMDM
    }

    function Get-RecentMdmEvent {
        $events = Invoke-ImmyCommand {
            # Enrollment failures (ex. the server's UserLicense fault) land in the Enrollment log, not Admin.
            foreach ($log in 'Enrollment', 'Admin') {
                Get-WinEvent -FilterHashtable @{
                    LogName   = "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/$log"
                    Level     = 1, 2, 3
                    StartTime = (Get-Date).AddMinutes(-10)
                } -MaxEvents 10 -ErrorAction SilentlyContinue |
                    ForEach-Object { "$($_.TimeCreated.ToString('s')) $log Id=$($_.Id) $($_.Message)" }
            }
        }
        $text = ($events | Out-String)
        if ([string]::IsNullOrWhiteSpace($text)) { $text = '(no warning or error events in the MDM Enrollment or Admin logs in the last 10 minutes)' }
        if ($text -match 'UserLicense|0x80180018') {
            $text = "The enrolling account has no Intune license (server fault UserLicense). Intune device licenses do not cover the account itself.`n$text"
        }
        $text
    }

    function Wait-ForEnrollment {
        # Returns the last state read; caller checks .Enrolled
        param([int]$Checks = 30)
        $attempt = 0
        do {
            Start-Sleep -Seconds 10
            $attempt++
            $current = Get-IntuneEnrollmentState
            Write-Progress -Activity 'Waiting for Intune enrollment' -CurrentOperation "Check $attempt of $Checks" -PercentComplete ([int]($attempt / $Checks * 100))
        } while (-not $current.Enrolled -and $attempt -lt $Checks)
        Write-Progress -Activity 'Waiting for Intune enrollment' -Completed
        $current
    }

    # ================================================================ DEM PATH helpers
    function Get-DemIdentity {
        # UPN of the DEM account, without requesting a token
        if ($OAuthInfo -and $OAuthInfo.accessToken) {
            $claims = Parse-JWT $OAuthInfo.accessToken
            return ($claims | ForEach-Object { $_.upn }) | Select-Object -First 1
        }
        return $DEMUsername
    }

    function Get-DemEnrollmentToken {
        # Returns @{ Token; Upn; Tid; Aud }. Never log .Token.
        if ($OAuthInfo -and $OAuthInfo.accessToken) {
            $token = $OAuthInfo.accessToken
        } elseif ($DEMUsername) {
            # Same first-party client Immy's Configure Directory uses for ROPC; only the resource differs.
            $body = @{
                resource   = 'https://enrollment.manage.microsoft.com/'
                client_id  = '1b730954-1685-4b74-9bfd-dac224a7b894'
                grant_type = 'password'
                username   = $DEMUsername
                password   = "$DEMPassword"
                scope      = 'openid'
            }
            try {
                $response = Invoke-RestMethod -Method Post -Uri "https://login.microsoftonline.com/$AzureTenantId/oauth2/token" -ContentType 'application/x-www-form-urlencoded' -Body $body -ErrorAction Stop
            } catch {
                $desc = $null
                try { $desc = ($_.ErrorDetails.Message | ConvertFrom-Json).error_description } catch { Write-Verbose 'The sign-in error response was not JSON; using the exception message.' }
                if (-not $desc) { $desc = $_.Exception.Message }
                throw "DEM sign-in failed for $DEMUsername. $desc If this mentions MFA (AADSTS50076/50079), use the OAuth2 option instead."
            }
            $token = $response.access_token
        } else {
            throw 'EntraJoinedOrDEM needs DEM credentials (OAuth2 consent or DEMUsername/DEMPassword) on the deployment.'
        }

        $claims = Parse-JWT $token | Select-Object -First 1
        $identity = [pscustomobject]@{ Token = $token; Upn = $claims.upn; Tid = $claims.tid; Aud = $claims.aud }
        $expiresUtc = $null
        # Metascripts run in constrained language: [DateTimeOffset] is not callable, [datetime] is.
        if ($claims.exp) { $expiresUtc = (Get-Date -Date '1970-01-01T00:00:00Z').ToUniversalTime().AddSeconds([double]$claims.exp) }
        $expText = '(no exp claim)'
        if ($expiresUtc) { $expText = "$($expiresUtc.ToString('s'))Z" }
        # appid and scp are logged so a working token shows what the enrollment service needs
        Write-Host "DEM token: upn=$($identity.Upn) tid=$($identity.Tid) aud=$($identity.Aud) appid=$($claims.appid) scp=$($claims.scp) exp=$expText"
        if ($expiresUtc -and $expiresUtc -lt (Get-Date).ToUniversalTime().AddMinutes(5)) {
            throw "The DEM access token expired at $($expiresUtc.ToString('s'))Z. Re-consent the OAuthInfo parameter on this deployment (sign in as the DEM account again)."
        }
        if ($identity.Tid -ne $AzureTenantId) {
            throw "The DEM account belongs to tenant $($identity.Tid), but this Immy tenant is bound to $AzureTenantId. Not enrolling."
        }
        if ([string]::IsNullOrWhiteSpace($identity.Upn)) {
            throw 'The DEM token has no upn claim; cannot enroll.'
        }
        $identity
    }

    function Test-DemEnrollment {
        # $true = enrolled in this tenant. Throws if enrolled somewhere else.
        $demUpn = Get-DemIdentity
        $demDomain = ($demUpn -split '@' | Select-Object -Last 1)
        if ([string]::IsNullOrWhiteSpace($State.EnrollmentsJson)) {
            throw 'Could not read the MDM enrollment list from this PC. Not treating it as enrolled.'
        }
        $enrollments = @($State.EnrollmentsJson | ConvertFrom-Json)
        foreach ($e in $enrollments) {
            if ($e.AADTenantID) {
                if ($e.AADTenantID -ne $AzureTenantId) {
                    throw "This PC has an MDM enrollment ($($e.EnrollmentId)) for tenant $($e.AADTenantID), not $AzureTenantId. Not touching it."
                }
            } elseif ($e.Upn -and $demDomain -and ($e.Upn -notlike "*@$demDomain")) {
                # MDM-only enrollments record the UPN but no tenant ID, so compare domains
                throw "This PC has an MDM enrollment ($($e.EnrollmentId)) as $($e.Upn), which does not match the DEM account's domain. Not touching it."
            }
        }
        [bool]$State.Enrolled
    }

    function Invoke-DemEnrollment {
        $identity = Get-DemEnrollmentToken
        $demUpn = $identity.Upn
        $demToken = $identity.Token
        $discovery = $MdmDiscoveryUrl

        $result = Invoke-ImmyCommand -Timeout 300 {
            if (-not ('ImmyMdm.Registration' -as [type])) {
                Add-Type -Namespace 'ImmyMdm' -Name 'Registration' -MemberDefinition @'
[DllImport("mdmregistration.dll", CharSet = CharSet.Unicode)]
public static extern int RegisterDeviceWithManagement(string pszUPN, string ppszMDMServiceUri, string ppszAccessToken);
'@
            }
            $hr = [ImmyMdm.Registration]::RegisterDeviceWithManagement($using:demUpn, $using:discovery, $using:demToken)
            [pscustomobject]@{ HResult = ('0x{0:X8}' -f $hr) }
        }
        $demToken = $null
        $identity.Token = $null
        $result
    }

    # ================================================================ REMOVE PATH helpers
    function Get-MdmEnrollmentList {
        param($FromState)
        if ([string]::IsNullOrWhiteSpace($FromState.EnrollmentsJson)) {
            throw 'Could not read the MDM enrollment list from this PC. Not judging its enrollment.'
        }
        @($FromState.EnrollmentsJson | ConvertFrom-Json)
    }

    function Invoke-MdmUnenrollment {
        # Same effect as Settings > Access work or school > Disconnect. SYSTEM only.
        Invoke-ImmyCommand -Timeout 300 {
            if (-not ('ImmyMdm.Unregistration' -as [type])) {
                Add-Type -Namespace 'ImmyMdm' -Name 'Unregistration' -MemberDefinition @'
[DllImport("mdmregistration.dll", CharSet = CharSet.Unicode)]
public static extern int UnregisterDeviceWithManagement(IntPtr enrollmentID);
'@
            }
            $hr = [ImmyMdm.Unregistration]::UnregisterDeviceWithManagement([IntPtr]::Zero)
            [pscustomobject]@{ HResult = ('0x{0:X8}' -f $hr) }
        }
    }

    # ================================================================ METHODS
    switch ($method) {
        'get' {
            return $State
        }

        'test' {
            if ($Path -eq 'Remove') {
                $list = Get-MdmEnrollmentList -FromState $State
                if ($list.Count -eq 0) {
                    Write-Host 'No MDM enrollment on this PC.'
                    return $true
                }
                Write-Warning "This PC has an MDM enrollment ($(($list | ForEach-Object { "$($_.EnrollmentId) $($_.Upn)" }) -join '; ')). NotEnrolled will remove it."
                return $false
            }
            if ($Path -eq 'DEM') {
                $ok = Test-DemEnrollment
            } else {
                $ok = [bool]$State.Enrolled
            }
            if ($ok) {
                Write-Host "Enrolled in Intune. Enrollment $($State.EnrollmentId) ($($State.EnrollmentUpn)), MDM certificate valid until $($State.MdmCertExpires)."
            } else {
                Write-Warning "NOT enrolled in Intune. Enrollment key in the enrolled state: $([bool]$State.EnrollmentId). Valid MDM certificate: $([bool]$State.MdmCertExpires)."
            }
            return $ok
        }

        'set' {
            if ($Path -eq 'Remove') {
                $list = Get-MdmEnrollmentList -FromState $State
                if ($list.Count -eq 0) {
                    Write-Host 'No MDM enrollment on this PC. Nothing to do.'
                    return
                }
                Write-Host "Removing MDM enrollment: $(($list | ForEach-Object { "$($_.EnrollmentId) $($_.Upn)" }) -join '; ')"
                $result = Invoke-MdmUnenrollment
                if (-not $result) {
                    throw 'Could not run the unenrollment on this PC (the agent connection failed).'
                }
                Write-Host "UnregisterDeviceWithManagement returned $($result.HResult)."
                if ($result.HResult -ne '0x00000000') {
                    throw "Unenrollment failed with HRESULT $($result.HResult). Recent MDM events:`n$(Get-RecentMdmEvent)"
                }
                $attempt = 0
                do {
                    Start-Sleep -Seconds 10
                    $attempt++
                    $remaining = Get-MdmEnrollmentList -FromState (Get-IntuneEnrollmentState)
                } while ($remaining.Count -gt 0 -and $attempt -lt 12)
                if ($remaining.Count -gt 0) {
                    throw "Unenrollment call succeeded but the enrollment is still present after 2 minutes. Recent MDM events:`n$(Get-RecentMdmEvent)"
                }
                Write-Host 'MDM enrollment removed. The device record in Intune and Entra is not deleted by this task.'
                return
            }
            if ($Path -eq 'DEM') {
                if (Test-DemEnrollment) {
                    Write-Host 'Already enrolled in Intune. Nothing to do.'
                    return
                }
                Write-Host 'Enrolling MDM-only with the device enrollment manager account (no Entra join).'
                $result = Invoke-DemEnrollment
                if (-not $result) {
                    throw 'Could not run the enrollment on this PC (the agent connection failed).'
                }
                Write-Host "RegisterDeviceWithManagement returned $($result.HResult)."
                if ($result.HResult -ne '0x00000000') {
                    throw "MDM-only enrollment failed with HRESULT $($result.HResult). Recent MDM events:`n$(Get-RecentMdmEvent)"
                }
                $after = Wait-ForEnrollment -Checks 18
                if ($after.Enrolled) {
                    Write-Host "Enrolled in Intune. Enrollment $($after.EnrollmentId) ($($after.EnrollmentUpn))."
                    return
                }
                throw "Enrollment call succeeded but no enrollment with a valid MDM certificate appeared within 3 minutes. Recent MDM events:`n$(Get-RecentMdmEvent)"
            }

            # ---- Joined path
            if ($State.Enrolled) {
                Write-Host 'Already enrolled in Intune. Nothing to do.'
                return
            }

            $mdmSettingsPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM'
            $null = Get-WindowsRegistryValue -Path $mdmSettingsPath -Name 'AutoEnrollMDM' | RegistryShould-Be -Value 1
            $null = Get-WindowsRegistryValue -Path $mdmSettingsPath -Name 'UseAADCredentialType' | RegistryShould-Be -Value 1

            $enrollmentPath = "HKLM:\SYSTEM\CurrentControlSet\Control\CloudDomainJoin\TenantInfo\$AzureTenantId"
            $null = Get-WindowsRegistryValue -Path $enrollmentPath -Name 'MdmEnrollmentUrl' | RegistryShould-Be -Value $MdmDiscoveryUrl -Type String
            $null = Get-WindowsRegistryValue -Path $enrollmentPath -Name 'MdmTermsOfUseUrl' | RegistryShould-Be -Value 'https://portal.manage.microsoft.com/TermsofUse.aspx' -Type String
            $null = Get-WindowsRegistryValue -Path $enrollmentPath -Name 'MdmComplianceUrl' | RegistryShould-Be -Value 'https://portal.manage.microsoft.com/?portalAction=Compliance' -Type String

            $null = Set-ScheduledTask -TaskName $TaskName -TaskDesc $TaskDesc -Trigger AtLogOn -Scope System -ScriptContent $EnrollerScript
            Write-Host "Registered scheduled task '$TaskName' (SYSTEM, at logon)."

            $dsreg = Invoke-ImmyCommand -ContextString User { dsregcmd /status | Out-String }
            $hasPrt = ("$dsreg" -match 'AzureAdPrt\s*:\s*YES')
            if (-not $hasPrt) {
                Write-Warning 'No Entra user with a valid PRT is signed in. Enrollment is pending the next Entra user logon; this PC stays non-compliant until then.'
                return
            }

            Write-Host 'Entra user with a PRT is signed in. Running the enroller now.'
            $null = Invoke-ImmyCommand { & "$env:windir\System32\deviceenroller.exe" /c /AutoEnrollMDM }

            $after = Wait-ForEnrollment -Checks 30
            if ($after.Enrolled) {
                Write-Host "Enrolled in Intune. Enrollment $($after.EnrollmentId) ($($after.EnrollmentUpn))."
                return
            }
            throw "Enroller ran but this PC did not enroll in Intune within 5 minutes. Recent MDM events:`n$(Get-RecentMdmEvent)"
        }
    }
}
