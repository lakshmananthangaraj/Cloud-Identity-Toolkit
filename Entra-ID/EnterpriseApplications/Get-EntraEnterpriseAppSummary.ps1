<#

Author       : Lakshmanan Thangaraj
Version      : 2.0
Created-On   : 07 December 2026
Modified-On  : 07 December 2026

.SYNOPSIS
    Counts Entra enterprise applications by SSO type for reporting tables.

.DESCRIPTION
    Reads application service principals from Microsoft Graph (server-side filtered) and
    classifies every app into exactly one SSO type, so the type counts always add up to
    the total:

        SAML        preferredSingleSignOnMode = saml            (Confirmed)
        Password    preferredSingleSignOnMode = password        (Confirmed)
        OIDC        preferredSingleSignOnMode = oidc            (Confirmed)
        OIDC/OAuth  no SSO mode set, but redirect URIs exist    (Inferred)
        None        no SSO mode and no redirect URIs            (Not detected)

    Gallery membership and app origin (Microsoft / own tenant / external publisher) are
    reported as separate attributes because they overlap with the SSO types.

    Read-only. Optionally exports the per-app detail so every count can be verified.

.PARAMETER ExportPath
    Optional CSV path for the per-app detail. Must end in .csv.

.PARAMETER ExcludeMicrosoftApps
    Excludes Microsoft first-party service principals from all counts.

.PARAMETER IncludeDetail
    Adds a Detail property (the per-app objects) to the returned summary object.

.PARAMETER DisconnectWhenDone
    Disconnects the Microsoft Graph session when the function finishes.

.INPUTS
    None

.OUTPUTS
    System.Management.Automation.PSCustomObject

.EXAMPLE
    Get-EntraEnterpriseAppSummary

    Returns the summary counts for all enterprise applications.

.EXAMPLE
    Get-EntraEnterpriseAppSummary -ExcludeMicrosoftApps -ExportPath .\apps.csv -Verbose

    Counts non-Microsoft apps, exports the per-app detail and shows timing.

.EXAMPLE
    $r = Get-EntraEnterpriseAppSummary -IncludeDetail
    $r.Detail | Where-Object { $_.SsoType -eq 'OIDC/OAuth' } | Format-Table DisplayName, Evidence

    Lists the apps behind the inferred OIDC/OAuth count.

.NOTES
    ─────────────────────────────────────────────────────────────────────────────
    Version History:
    ─────────────────────────────────────────────────────────────────────────────
    2.0 (07-Dec-2026) - Mutually exclusive SSO types (counts reconcile to total);
                        real 'oidc' SSO mode replaces placeholder value; password SSO
                        and no-SSO counts added; OIDC split into Confirmed/Inferred;
                        server-side filter and page size; AppOrigin and Confidence
                        columns; both Microsoft publisher tenants excluded; CSV formula
                        injection guard; optional disconnect; terminating errors reported
    1.0 (07-Dec-2026) - Initial release

    ─────────────────────────────────────────────────────────────────────────────
    Pre-Requisites:
    ─────────────────────────────────────────────────────────────────────────────
    1. Microsoft.Graph.Authentication and Microsoft.Graph.Applications modules
    2. Application.Read.All permission (delegated or application)

    ─────────────────────────────────────────────────────────────────────────────
    Known Limitations:
    ─────────────────────────────────────────────────────────────────────────────
    - Graph has no property that labels an app as OIDC unless preferredSingleSignOnMode
      is 'oidc'. Apps counted as OIDC/OAuth (Inferred) are a best estimate from redirect
      URIs and could not be confirmed per app from a single property.
    - Apps with no SSO mode and no redirect URIs (for example API-only or background
      apps) are reported as 'None', not as a confirmed absence of sign-in.
    - Gallery detection relies on Microsoft's gallery tags on the service principal.
    - The two Microsoft publisher tenant IDs are public first-party identifiers, used
      only to recognise Microsoft apps. They are not specific to your tenant.
    - Managed identities are excluded by the servicePrincipalType filter.

.LINK
    https://learn.microsoft.com/graph/api/serviceprincipal-list
.LINK
    https://learn.microsoft.com/graph/api/resources/serviceprincipal

#>

Function Get-EntraEnterpriseAppSummary
{
    [CmdletBinding()]
    param (
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [ValidateScript({ $_ -notmatch '\.\.' })]
        [ValidatePattern('\.csv$')]
        [string]$ExportPath,

        [Parameter()]
        [switch]$ExcludeMicrosoftApps,

        [Parameter()]
        [switch]$IncludeDetail,

        [Parameter()]
        [switch]$DisconnectWhenDone
    )

    Function ConvertTo-CsvSafe
    {
        # Neutralises spreadsheet formula injection from app display names.
        param ([string]$Value)

        If ($Value -match '^[=+\-@]')
        {
            Return "'$Value"
        }
        Return $Value
    }

    Try
    {
        # ── Prerequisites ─────────────────────────────────────────────────────
        ForEach ($cmd in 'Get-MgServicePrincipal', 'Connect-MgGraph', 'Get-MgContext')
        {
            If (-not (Get-Command -Name $cmd -ErrorAction SilentlyContinue))
            {
                Throw "$cmd not found. Install Microsoft.Graph.Authentication and Microsoft.Graph.Applications."
            }
        }

        $context = Get-MgContext
        If (-not $context)
        {
            Connect-MgGraph -Scopes 'Application.Read.All' -ErrorAction Stop | Out-Null
            $context = Get-MgContext
        }

        $acceptedScopes = @('Application.Read.All', 'Application.ReadWrite.All', 'Directory.Read.All')
        If (-not (@($context.Scopes) | Where-Object { $_ -in $acceptedScopes }))
        {
            Write-Warning 'Application.Read.All could not be confirmed from the session. A 403 means the permission is missing.'
        }

        # Microsoft first-party publisher tenants (Microsoft Services, Microsoft Corp).
        $microsoftTenantIds = @('f8cdef31-a31e-4b4a-93e4-5f571e91255a', '72f988bf-86f1-41af-91ab-2d7cd011db47')
        $ownTenantId = $context.TenantId

        # ── Retrieve ──────────────────────────────────────────────────────────
        $props = 'Id', 'DisplayName', 'AppId', 'ServicePrincipalType', 'PreferredSingleSignOnMode',
                 'Tags', 'ReplyUrls', 'AppOwnerOrganizationId'

        Write-Verbose 'Retrieving application service principals...'
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $allApps = @(Get-MgServicePrincipal -All -PageSize 999 `
                -Filter "servicePrincipalType eq 'Application'" -Property $props -ErrorAction Stop)
        Write-Verbose ("Retrieved {0} service principals in {1}s." -f $allApps.Count, [math]::Round($sw.Elapsed.TotalSeconds, 1))

        $apps = $allApps
        $microsoftExcluded = 0
        If ($ExcludeMicrosoftApps)
        {
            $apps = @($allApps | Where-Object { $_.AppOwnerOrganizationId -notin $microsoftTenantIds })
            $microsoftExcluded = $allApps.Count - $apps.Count
            Write-Verbose "Microsoft first-party apps excluded: $microsoftExcluded"
        }

        # ── Classify (one SSO type per app) ───────────────────────────────────
        $detail = New-Object 'System.Collections.Generic.List[object]'
        ForEach ($a in $apps)
        {
            $mode = $a.PreferredSingleSignOnMode
            $redirectCount = @($a.ReplyUrls).Count
            $modeText = If ([string]::IsNullOrEmpty($mode)) { 'not set' } Else { $mode }

            If ($mode -eq 'saml')
            {
                $ssoType = 'SAML'
                $confidence = 'Confirmed'
                $evidence = 'preferredSingleSignOnMode = saml'
            }
            ElseIf ($mode -eq 'password')
            {
                $ssoType = 'Password'
                $confidence = 'Confirmed'
                $evidence = 'preferredSingleSignOnMode = password'
            }
            ElseIf ($mode -eq 'oidc')
            {
                $ssoType = 'OIDC'
                $confidence = 'Confirmed'
                $evidence = 'preferredSingleSignOnMode = oidc'
            }
            ElseIf ($redirectCount -gt 0)
            {
                $ssoType = 'OIDC/OAuth'
                $confidence = 'Inferred'
                $evidence = "SSO mode $modeText; $redirectCount redirect URI(s) present"
            }
            Else
            {
                $ssoType = 'None'
                $confidence = 'Not detected'
                $evidence = "SSO mode $modeText; no redirect URIs"
            }

            $isGallery = ($a.Tags -contains 'WindowsAzureActiveDirectoryGalleryApplicationPrimaryV1') -or
                         ($a.Tags -contains 'WindowsAzureActiveDirectoryGalleryApplicationNonPrimaryV1')

            If ($a.AppOwnerOrganizationId -in $microsoftTenantIds)
            {
                $origin = 'Microsoft'
            }
            ElseIf ($ownTenantId -and ($a.AppOwnerOrganizationId -eq $ownTenantId))
            {
                $origin = 'Own tenant'
            }
            ElseIf ([string]::IsNullOrEmpty($a.AppOwnerOrganizationId))
            {
                $origin = 'Unknown'
            }
            Else
            {
                $origin = 'External publisher'
            }

            $detail.Add([PSCustomObject]@{
                DisplayName      = $a.DisplayName
                AppId            = $a.AppId
                ObjectId         = $a.Id
                SsoType          = $ssoType
                Confidence       = $confidence
                Evidence         = $evidence
                IsGallery        = $isGallery
                AppOrigin        = $origin
                RedirectUriCount = $redirectCount
            })
        }

        # ── Summarise ─────────────────────────────────────────────────────────
        $saml     = @($detail | Where-Object { $_.SsoType -eq 'SAML' }).Count
        $password = @($detail | Where-Object { $_.SsoType -eq 'Password' }).Count
        $oidc     = @($detail | Where-Object { $_.SsoType -eq 'OIDC' }).Count
        $inferred = @($detail | Where-Object { $_.SsoType -eq 'OIDC/OAuth' }).Count
        $none     = @($detail | Where-Object { $_.SsoType -eq 'None' }).Count

        If (($saml + $password + $oidc + $inferred + $none) -ne $detail.Count)
        {
            Write-Warning 'SSO type counts do not add up to the total. Review the per-app detail.'
        }

        $summary = [PSCustomObject]@{
            TotalEnterpriseApps   = $detail.Count
            SamlSso               = $saml
            PasswordSso           = $password
            OidcConfirmed         = $oidc
            OidcOAuthInferred     = $inferred
            OidcOAuthTotal        = ($oidc + $inferred)
            NoSsoDetected         = $none
            GalleryApps           = @($detail | Where-Object { $_.IsGallery }).Count
            MicrosoftAppsExcluded = $microsoftExcluded
            GeneratedOn           = (Get-Date).ToString('dd MMM yyyy HH:mm')
        }

        # ── Export ────────────────────────────────────────────────────────────
        If ($ExportPath)
        {
            $fullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ExportPath)
            $folder = Split-Path -Path $fullPath -Parent
            If (-not (Test-Path -Path $folder))
            {
                New-Item -Path $folder -ItemType Directory -Force | Out-Null
            }

            $detail | ForEach-Object {
                $row = $_ | Select-Object *
                $row.DisplayName = ConvertTo-CsvSafe -Value $row.DisplayName
                $row
            } | Export-Csv -Path $fullPath -NoTypeInformation -Encoding UTF8

            Write-Verbose "Per-app detail exported to $fullPath"
        }

        If ($IncludeDetail)
        {
            $summary | Add-Member -NotePropertyName Detail -NotePropertyValue $detail.ToArray()
        }

        $summary
    }
    Catch
    {
        Write-Error "Failed to build enterprise application summary: $($_.Exception.Message)"
    }
    Finally
    {
        If ($DisconnectWhenDone -and (Get-Command -Name Disconnect-MgGraph -ErrorAction SilentlyContinue))
        {
            Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null
        }
    }
}
