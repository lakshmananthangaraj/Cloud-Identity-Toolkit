<#

Author          : Lakshmanan Thangaraj
Version         : 1.4
Created-On      : 13 December 2026
Modified-On     : 15 December 2026

.SYNOPSIS
    Finds stale applications in Entra ID (no sign-in activity for N days),
    excluding Microsoft first-party apps by default, and generates reports
    (CSV, JSON, HTML).

.DESCRIPTION
    This function retrieves service principals from Entra ID (Microsoft Graph
    beta endpoint), classifies each one (SaaS / Enterprise App, App Proxy,
    Managed Identity, Application) and compares its last sign-in activity with
    a stale threshold (default 30 days).

    Primary data source (always used):
        /reports/servicePrincipalSignInActivities
        Gives the last sign-in per application across four activity buckets:
            - Delegated, app acting as client   (users signing in to the app)
            - Delegated, app acting as resource (users signing in via the app's API)
            - App-only, app acting as client    (the app's own sign-ins)
            - App-only, app acting as resource

    Optional deep check (-DetailedSignInTypes):
        Queries /auditLogs/signIns per application for the four sign-in event
        types - interactiveUser, nonInteractiveUser, servicePrincipal and
        managedIdentity - and reconciles the result. A stale candidate that has
        sign-in events in the logs is re-classified as Active. Sign-in logs are
        retained for 30 days at most, so the log window is capped at 30 days.

    Status values:
        Active              Last sign-in is within the stale threshold.
        Stale               Last sign-in is older than the stale threshold.
        No Sign-In Record   No activity record found and the app is older than
                            the stale threshold. Counted as stale.
        New (Grace Period)  No activity record but the app was created within
                            the stale threshold. Not counted as stale.

    The tool supports both a direct bearer token and client credentials
    (app-only) authentication, with automatic token renewal during sequential
    runs. Parallel processing (PowerShell 7+) is used only for the optional
    sign-in log lookups, and only when there are enough applications to
    benefit from it.

    Outputs include:
        - CSV file (all evaluated applications)
        - JSON file (all evaluated applications)
        - HTML report (single-file dashboard: Overview, All Apps, Stale
          Findings, Recommendations, Explorer, Analytics and Raw Data)

.PARAMETER AccessToken
    A valid OAuth 2.0 Bearer token for Microsoft Graph API.
    Required when using the DirectToken parameter set.
    Required permissions: Application.Read.All, AuditLog.Read.All
    (plus Directory.Read.All when -DetailedSignInTypes is used).

.PARAMETER ClientId
    The Application (client) ID of the Azure AD app registration (GUID).
    Required when using the ClientCredentials parameter set.

.PARAMETER ClientSecret
    The client secret associated with the Azure AD app registration, supplied
    as a SecureString. Example:
        $secret = Read-Host -Prompt "Enter client secret" -AsSecureString
    Required when using the ClientCredentials parameter set.

.PARAMETER TenantId
    The Directory (tenant) ID or primary domain of the Entra ID tenant to query.
    Required when using the ClientCredentials parameter set.

.PARAMETER StaleDays
    Number of days without sign-in activity after which an application is
    considered stale. Valid range: 1-730. Default: 30.

.PARAMETER exportFormat
    Specifies the export format for the report. Valid values:
        None   - No CSV/JSON export (HTML is still generated)
        CSV    - Export to CSV only
        JSON   - Export to JSON only
        Both   - Export to both CSV and JSON
    Default: None

.PARAMETER exportPath
    Full path (without extension) where the report files will be saved.
    If not specified, a timestamped path under C:\Temp\StaleEntraApps_<timestamp>
    is auto-generated. Path traversal sequences (..) are rejected.

.PARAMETER DetailedScope
    Used with -DetailedSignInTypes. Valid values:
        StaleOnly - Query sign-in logs only for stale candidates, to cross-check
                    them against the logs (default).
        All       - Query sign-in logs for every evaluated application, to also
                    get the last sign-in per event type for active apps.
                    Can be slow in large tenants.

.PARAMETER ThrottleLimit
    Number of parallel threads used for the sign-in log lookups when parallel
    mode is active. Valid range: 1-20. Default: 5.
    Values above 10 may cause throttling (HTTP 429).

.PARAMETER DetailedSignInTypes
    Also queries the sign-in logs for interactive, non-interactive, service
    principal and managed identity sign-ins, and reconciles the stale result.
    Requires Entra ID P1/P2 and the Directory.Read.All permission.

.PARAMETER IncludeMicrosoftApps
    Includes Microsoft first-party applications in the evaluation.
    By default they are excluded.

.PARAMETER IncludeDisabled
    Includes disabled service principals in the evaluation. By default they
    are excluded. The Enabled/Disabled status is always shown in the output.

.PARAMETER DisableParallel
    If set, disables parallel processing and forces sequential mode for the
    sign-in log lookups. Recommended where API throttling is a concern or when
    you need deterministic, step-by-step output.

.PARAMETER PassThru
    Returns the evaluated application objects to the pipeline.

.PARAMETER ShowHelp
    Displays a friendly, plain-language usage guide and exits immediately.
    No authentication is attempted and no other parameters are required
    when this switch is used.

.INPUTS
    None. This function does not accept pipeline input.

.OUTPUTS
    None by default. With -PassThru: an array of custom objects, one per
    evaluated application. Also exports files to disk.

.EXAMPLE
    $secret = Read-Host -Prompt "Enter client secret" -AsSecureString
    Get-StaleEntraApplications -ClientId "8ad5d2f5-xxxx" -ClientSecret $secret -TenantId "f4310b4f-xxxx"

    Finds applications with no sign-in activity in the last 30 days and
    generates the HTML report only.

.EXAMPLE
    Get-StaleEntraApplications -ClientId $id -ClientSecret $secret -TenantId $tid -StaleDays 90 -exportFormat Both

    Uses a 90-day threshold and exports CSV and JSON in addition to the HTML.

.EXAMPLE
    Get-StaleEntraApplications -ClientId $id -ClientSecret $secret -TenantId $tid -DetailedSignInTypes

    Cross-checks the stale candidates against the interactive, non-interactive,
    service principal and managed identity sign-in logs.

.EXAMPLE
    Get-StaleEntraApplications -AccessToken $token -DetailedSignInTypes -DetailedScope All -ThrottleLimit 5 -IncludeDisabled

    Direct token, per-type sign-in lookups for all apps, disabled apps included.

.EXAMPLE
    Get-StaleEntraApplications -ShowHelp

    Displays the friendly usage guide and exits.

.NOTES
    ─────────────────────────────────────────────────────────────────────────────
    Version History:
    ─────────────────────────────────────────────────────────────────────────────
        1.4 (13-Dec-2026)  - Fixed 'Argument types do not match' with -DetailedScope All on PowerShell 7.6
                            (the record list is now converted with ToArray()).
        1.3 (13-Dec-2026)  - Redesigned the HTML report to match the App Proxy Zero Trust dashboard (sidebar,
                            seven pages, detail drawer, exports). Scan and evaluation logic unchanged.
        1.2 (13-Dec-2026)  - Fixed 'Argument types do not match' on PowerShell 7.6 (typed list passed to
                            an [array] parameter); Records parameters are now [object[]].
        1.1 (13-Dec-2026)  - Fixed errors when StrictMode is on or an app has no activity record
                            (strict-mode safe date helper). Fixed export path given as a folder.
        1.0 (13-Dec-2026)  - Initial release.

    ─────────────────────────────────────────────────────────────────────────────
    Pre-Requisites:
    ─────────────────────────────────────────────────────────────────────────────
        1. Azure AD App Registration with admin-consented API permissions
           (Application type):
                Application.Read.All
                AuditLog.Read.All
                Directory.Read.All   (only for -DetailedSignInTypes)

        2. Entra ID P1 or P2 licence (required for the sign-in reports and logs).

        3. When using client credentials, the app registration must have a
           client secret configured.

        4. PowerShell 5.1 or later. PowerShell 7+ is needed only for the optional
           parallel sign-in log lookups (ForEach-Object -Parallel is PS7-only
           syntax; on 5.1 the script falls back to sequential mode).

        5. Optional: Organization.Read.All, used only to show the tenant display
           name in the report. The scan works without it.

    ─────────────────────────────────────────────────────────────────────────────
    Functions:
    ─────────────────────────────────────────────────────────────────────────────
        Show-FriendlyHelp
            Prints a plain-language usage guide via Write-Host and exits.

        Connect-EntraID
            Authenticates to Microsoft Graph using the client credentials flow
            and returns a bearer token. Stores credentials and refresh interval
            in global variables for automatic renewal.

        RequestAccessToken / ShouldRenewToken / RenewTokenIfNeeded
            Internal helpers that manage the token lifecycle for client
            credentials authentication during sequential runs.

        Get-TenantIdFromToken
            Reads the tenant ID (tid claim) from the access token.

        Get-TenantDetails
            Retrieves the tenant display name (best effort) for the report.

        Invoke-GraphGetWithRetry / Get-GraphPagedResults / Get-RetryAfterSeconds
            Graph GET helpers with paging and retry on HTTP 429/502/503/504.

        ConvertTo-UtcDateTime / ConvertTo-HtmlSafeText
            Date normalisation and HTML encoding helpers.

        Get-AppCategory
            Classifies a service principal as SaaS / Enterprise App, App Proxy,
            Managed Identity or Application.

        Get-StaleAppRecord
            Builds the evaluated record for one application.

        Get-StaleSummary
            Calculates the hygiene score and the breakdowns for the report.

        Show-StaleInsights
            Displays the score and breakdown in the console.

        Generate-HtmlReport
            Produces the HTML dashboard.

        Write-CenteredText, Write-Banner, Write-Section, Write-StageHeader,
        Write-ProgressBar
            UI helpers for consistent, colourful console output.

    ─────────────────────────────────────────────────────────────────────────────
    EXECUTION FLOW
    ─────────────────────────────────────────────────────────────────────────────
        Step 0  →  If -ShowHelp was supplied, print the friendly guide and exit.
        Step 1  →  Authenticate (direct token or client credentials).
        Step 2  →  Discover service principals (paginated), exclude Microsoft
                    first-party and disabled apps unless included.
        Step 3  →  Retrieve the service principal sign-in activity report.
        Step 4  →  Classify each app and compute its status.
        Step 5  →  (Optional) Query sign-in logs per event type and reconcile.
        Step 6  →  Calculate the hygiene score and display insights.
        Step 7  →  Generate reports (CSV, JSON, HTML) as requested.

    ─────────────────────────────────────────────────────────────────────────────
    Known Limitations:
    ─────────────────────────────────────────────────────────────────────────────
        - The script uses /beta Graph endpoints (servicePrincipals and
            reports/servicePrincipalSignInActivities). Beta endpoints are subject
            to change and are not recommended for production without monitoring
            for breaking changes.
        - The activity report gives the last sign-in per bucket (delegated /
            app-only, client / resource). It does not split user sign-ins into
            interactive vs non-interactive. Use -DetailedSignInTypes for that.
        - Whether managed identity sign-ins are fully covered by the activity
            report could not be confirmed. For managed identities, use
            -DetailedSignInTypes to cross-check stale candidates.
        - Sign-in logs are retained for 30 days at most, so the log window is
            min(StaleDays, 30). A log hit always proves recent activity; an empty
            log result does not prove inactivity beyond 30 days.
        - "No Sign-In Record" means no record was found in the report. It could
            not be confirmed that the app has never signed in.
        - App type detection is based on service principal properties (tags,
            application template, SSO mode, publisher tenant) and is a best-effort
            classification. Custom non-gallery apps with SSO configured are
            reported as SaaS / Enterprise App.
        - Managed identity kind (system / user-assigned) is read from the
            alternativeNames property; if it is missing, the kind is reported as
            "Could not be confirmed".
        - Microsoft first-party apps are identified by their publisher tenant
            (appOwnerOrganizationId) being one of the two known Microsoft tenants
            listed in the script.
        - In parallel mode, the token is renewed between batches of 100 apps
            (client credentials only). With -AccessToken (direct token) there is
            no renewal, so the token must outlive the whole run.
        - The HTML report embeds every evaluated application, so the file grows with
            the tenant size. Fonts load from Google Fonts and fall back to system
            fonts when offline.
        - The client secret is marshaled to plaintext in memory for the brief
            moment required to build the OAuth token request body. This is
            inherent to the client-credentials grant type, not a script shortcut.

.LINK
    Microsoft Graph API - List servicePrincipalSignInActivities
    https://learn.microsoft.com/en-us/graph/api/reportroot-list-serviceprincipalsigninactivities

.LINK
    Microsoft Graph API - List signIns
    https://learn.microsoft.com/en-us/graph/api/signin-list

.LINK
    Microsoft Graph API - List servicePrincipals
    https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list

.LINK
    Analyze activity logs with Microsoft Graph
    https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-analyze-activity-logs-with-microsoft-graph

#>


# ─────────────────────────────────────────────────────────────────────────────
# Friendly Help
# ─────────────────────────────────────────────────────────────────────────────

Function Show-FriendlyHelp {
    Write-Host ""
    Write-Host "  ╔══════════════════════════════════════════════════════════════╗" -ForegroundColor Cyan
    Write-Host "  ║              Entra ID — Stale Application Scanner            ║" -ForegroundColor Cyan
    Write-Host "  ║                    Version 1.4  |  Help                      ║" -ForegroundColor Cyan
    Write-Host "  ╚══════════════════════════════════════════════════════════════╝" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  What this script does:" -ForegroundColor Yellow
    Write-Host "    Finds applications in Entra ID with no sign-in activity for a number"
    Write-Host "    of days (default 30), excluding Microsoft first-party apps. Covers"
    Write-Host "    SaaS / Enterprise apps, App Proxy apps, managed identities and"
    Write-Host "    applications. Generates reports (CSV, JSON, HTML)."
    Write-Host ""
    Write-Host "  Authentication options:" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "  Option A - Direct Bearer Token:" -ForegroundColor Cyan
    Write-Host "    -AccessToken    Access token with the permissions listed below"
    Write-Host ""
    Write-Host "  Option B - Client Credentials Flow:" -ForegroundColor Cyan
    Write-Host "    -ClientId       Application (client) ID of your Azure AD app registration"
    Write-Host "    -ClientSecret   The app's client secret, as a SecureString (see example)"
    Write-Host "    -TenantId       Directory (tenant) ID of the Entra ID tenant"
    Write-Host ""
    Write-Host "  Other parameters:" -ForegroundColor Yellow
    Write-Host "    -StaleDays             Days without sign-in to be stale (default: 30)"
    Write-Host "    -exportFormat          None, CSV, JSON, Both (default: None)"
    Write-Host "    -exportPath            Custom path for export files (auto-generated if not specified)"
    Write-Host "    -DetailedSignInTypes   Also check sign-in logs per type (interactive,"
    Write-Host "                           non-interactive, service principal, managed identity)"
    Write-Host "    -DetailedScope         StaleOnly (default) or All, used with -DetailedSignInTypes"
    Write-Host "    -IncludeMicrosoftApps  Include Microsoft first-party apps (excluded by default)"
    Write-Host "    -IncludeDisabled       Include disabled service principals (excluded by default)"
    Write-Host "    -DisableParallel       Force sequential processing"
    Write-Host "    -ThrottleLimit         Parallel threads for log lookups (default: 5)"
    Write-Host "    -PassThru              Return the result objects to the pipeline"
    Write-Host "    -ShowHelp              Shows this guide and exits"
    Write-Host ""
    Write-Host "  Before you run it:" -ForegroundColor Yellow
    Write-Host "    1. Your app registration needs these Graph API Application permissions,"
    Write-Host "       admin-consented: Application.Read.All, AuditLog.Read.All"
    Write-Host "       (add Directory.Read.All if you use -DetailedSignInTypes)"
    Write-Host "    2. The tenant needs Entra ID P1 or P2 for the sign-in reports and logs."
    Write-Host ""
    Write-Host "  Example (Client Credentials):" -ForegroundColor Yellow
    Write-Host '    $secret = Read-Host -Prompt "Client secret" -AsSecureString'
    Write-Host '    Get-StaleEntraApplications -ClientId "<app-id>" -ClientSecret $secret -TenantId "<tenant-id>" -exportFormat Both'
    Write-Host ""
    Write-Host "  For full parameter and function documentation, run:" -ForegroundColor Green
    Write-Host "     Get-Help Get-StaleEntraApplications -Full"
    Write-Host ""
}

# ─────────────────────────────────────────────────────────────────────────────
# Token Renewal Helpers (for client credentials)
# ─────────────────────────────────────────────────────────────────────────────

Function RequestAccessToken {
    $tokenEndpoint = "https://login.microsoftonline.com/$global:TenantId/oauth2/v2.0/token"

    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($global:ClientSecretSecure)
    Try {
        $plainClientSecret = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)

        $tokenRequestBody = @{
            client_id     = $global:ClientId
            client_secret = $plainClientSecret
            scope         = "https://graph.microsoft.com/.default"
            grant_type    = "client_credentials"
        }
        $tokenResponse = Invoke-RestMethod -Uri $tokenEndpoint -Method POST -Body $tokenRequestBody
        $global:accessToken = $tokenResponse.access_token
        $global:tokenExpirationTime = (Get-Date).AddSeconds($tokenResponse.expires_in)
    }
    Finally {
        if ($bstr -ne [IntPtr]::Zero) {
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
        $plainClientSecret = $null
        $tokenRequestBody = $null
    }
}

Function ShouldRenewToken {
    if (!$global:accessToken -or !$global:tokenExpirationTime) {
        return $true
    }
    $timeToExpire = ($global:tokenExpirationTime - (Get-Date)).TotalMinutes
    return ($timeToExpire -lt $global:RefreshIntervalInMinutes)
}

Function RenewTokenIfNeeded {
    if (ShouldRenewToken) {
        Write-Host ""
        Write-Host "Refreshing Graph access token..." -ForegroundColor Yellow
        RequestAccessToken
        Write-Host "Token refreshed successfully." -ForegroundColor Green
    }
}

Function Connect-EntraID {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ClientId,

        [Parameter(Mandatory = $true)]
        [System.Security.SecureString]$ClientSecret,

        [Parameter(Mandatory = $true)]
        [string]$TenantId,

        [int]$RefreshInterval = 15
    )

    # Store globals for renewal
    $global:ClientId = $ClientId
    $global:ClientSecretSecure = $ClientSecret
    $global:TenantId = $TenantId
    $global:RefreshIntervalInMinutes = $RefreshInterval

    $global:accessToken = $null
    $global:tokenExpirationTime = $null

    RequestAccessToken
    return $global:accessToken
}

# ─────────────────────────────────────────────────────────────────────────────
# UI Helper Functions
# ─────────────────────────────────────────────────────────────────────────────

Function Write-CenteredText {
    param([string]$Text, [int]$Width = 80, [string]$Color = "White")
    $padding = [math]::Max(0, ($Width - $Text.Length) / 2)
    Write-Host (" " * $padding) -NoNewline
    Write-Host $Text -ForegroundColor $Color
}

Function Write-Banner {
    Clear-Host
    Write-Host ""
    Write-Host ("═" * 80) -ForegroundColor Cyan
    Write-CenteredText "Entra ID Stale Application Scanner v1.4" -Color White
    Write-Host ("═" * 80) -ForegroundColor Cyan
    Write-Host ""
}

Function Write-Section {
    param([string]$Title, [hashtable]$Data)
    Write-Host ""
    Write-Host "  $Title" -ForegroundColor Cyan
    Write-Host "  " -NoNewline
    Write-Host ("─" * 76) -ForegroundColor DarkGray
    foreach ($key in $Data.Keys) {
        $value = $Data[$key]
        if ([string]::IsNullOrWhiteSpace($value)) { $value = "None"; $valueColor = "DarkGray" }
        else { $valueColor = "White" }
        Write-Host "  " -NoNewline
        Write-Host $key.PadRight(20) -NoNewline -ForegroundColor Gray
        Write-Host ": " -NoNewline -ForegroundColor DarkGray
        Write-Host $value -ForegroundColor $valueColor
    }
}

Function Write-StageHeader {
    param([int]$StageNumber, [string]$StageTitle, [string]$Description)
    Write-Host ""
    Write-Host ("─" * 80) -ForegroundColor DarkGray
    Write-Host "  STAGE $($StageNumber): " -NoNewline -ForegroundColor Cyan
    Write-Host $StageTitle -ForegroundColor White
    if ($Description) {
        Write-Host "  $Description" -ForegroundColor Gray
    }
    Write-Host ""
}

Function Write-ProgressBar {
    param([int]$Current, [int]$Total, [string]$CurrentItem, [int]$BarWidth = 40)
    $percentage = [math]::Round(($Current / [math]::Max($Total, 1)) * 100)
    $completed = [math]::Floor($BarWidth * $Current / [math]::Max($Total, 1))
    $remaining = $BarWidth - $completed
    $bar = ("█" * $completed) + ("░" * $remaining)
    Write-Host "`r" -NoNewline
    Write-Host ("  Progress: ") -NoNewline -ForegroundColor Gray
    Write-Host $bar -NoNewline -ForegroundColor Cyan
    Write-Host (" {0,3}% ({1}/{2})" -f $percentage, $Current, $Total) -NoNewline -ForegroundColor White
    if ($CurrentItem) {
        $maxLength = 30
        $displayItem = if ($CurrentItem.Length -gt $maxLength) { $CurrentItem.Substring(0, $maxLength - 3) + "..." } else { $CurrentItem }
        Write-Host " | " -NoNewline -ForegroundColor DarkGray
        Write-Host $displayItem -NoNewline -ForegroundColor Cyan
    }
}

# ─────────────────────────────────────────────────────────────────────────────
# Tenant Helpers
# ─────────────────────────────────────────────────────────────────────────────

Function Get-TenantIdFromToken {
    param([string]$Token)
    Try {
        $parts = $Token.Split('.')
        if ($parts.Count -lt 2) { return $null }
        $payload = $parts[1].Replace('-', '+').Replace('_', '/')
        switch ($payload.Length % 4) {
            2 { $payload += '==' }
            3 { $payload += '=' }
        }
        $json = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($payload))
        $claims = $json | ConvertFrom-Json
        return $claims.tid
    }
    Catch {
        return $null
    }
}

Function Get-TenantDetails {
    # Best effort. Needs Organization.Read.All (or a directory read permission);
    # failure is not fatal and only affects the tenant name shown in the report.
    param ([string]$AccessToken)
    $tenantEndpoint = "https://graph.microsoft.com/beta/organization"
    $headers = @{ "Authorization" = "Bearer $AccessToken" }
    Try {
        $tenantResponse = Invoke-RestMethod -Uri $tenantEndpoint -Headers $headers -Method Get -ErrorAction Stop
        $org = @($tenantResponse.value)[0]
        return [PSCustomObject]@{
            TenantId   = $org.id
            TenantName = $org.displayName
        }
    }
    Catch {
        Write-Verbose "Tenant details could not be retrieved: $($_.Exception.Message)"
        return $null
    }
}

# ─────────────────────────────────────────────────────────────────────────────
# Generic Helpers
# ─────────────────────────────────────────────────────────────────────────────

Function ConvertTo-HtmlSafeText {
    param($Text)
    if ($null -eq $Text) { return '' }
    return [System.Net.WebUtility]::HtmlEncode([string]$Text)
}

Function ConvertTo-UtcDateTime {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    Try {
        if ($Value -is [datetime]) {
            $dt = $Value
        }
        else {
            $styles = [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal
            $dt = [datetime]::Parse("$Value", [System.Globalization.CultureInfo]::InvariantCulture, $styles)
        }
        if ($dt.Kind -eq [System.DateTimeKind]::Unspecified) {
            $dt = [datetime]::SpecifyKind($dt, [System.DateTimeKind]::Utc)
        }
        $utc = $dt.ToUniversalTime()
        if ($utc.Year -lt 1990) { return $null }   # placeholder dates such as 0001-01-01
        return $utc
    }
    Catch {
        return $null
    }
}

Function Get-RetryAfterSeconds {
    param($ErrorRecord)
    $seconds = 5
    Try {
        $response = $ErrorRecord.Exception.Response
        if ($response -and $response.Headers) {
            $raw = $null
            if ($response.Headers -is [System.Net.WebHeaderCollection]) {
                $raw = $response.Headers['Retry-After']
            }
            elseif ($response.Headers.RetryAfter -and $response.Headers.RetryAfter.Delta) {
                $raw = $response.Headers.RetryAfter.Delta.TotalSeconds
            }
            $parsed = 0.0
            if ($raw -and [double]::TryParse("$raw", [ref]$parsed) -and $parsed -gt 0) {
                $seconds = [math]::Ceiling($parsed)
            }
        }
    }
    Catch { }
    return [int][math]::Min($seconds, 120)
}

Function Invoke-GraphGetWithRetry {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$Uri,

        [Parameter(Mandatory = $true)]
        [hashtable]$Headers,

        [int]$MaxRetries = 5
    )

    $attempt = 0
    while ($true) {
        $attempt++
        Try {
            return Invoke-RestMethod -Uri $Uri -Headers $Headers -Method Get -ErrorAction Stop
        }
        Catch {
            $statusCode = 0
            if ($_.Exception.Response) {
                Try { $statusCode = [int]$_.Exception.Response.StatusCode } Catch { }
            }
            if (($statusCode -in 429, 502, 503, 504) -and $attempt -le $MaxRetries) {
                $wait = Get-RetryAfterSeconds -ErrorRecord $_
                Write-Verbose "HTTP $statusCode from Graph. Waiting $wait seconds (attempt $attempt of $MaxRetries)."
                Start-Sleep -Seconds $wait
            }
            else {
                throw
            }
        }
    }
}

Function Get-GraphPagedResults {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$Uri,

        [Parameter(Mandatory = $true)]
        [hashtable]$Headers,

        [switch]$RenewToken
    )

    $items = New-Object System.Collections.ArrayList
    $nextUri = $Uri
    do {
        if ($RenewToken) {
            RenewTokenIfNeeded
            $Headers['Authorization'] = "Bearer $($global:accessToken)"
        }
        $response = Invoke-GraphGetWithRetry -Uri $nextUri -Headers $Headers
        foreach ($item in @($response.value)) {
            $null = $items.Add($item)
        }
        $nextUri = $null
        if ($response.PSObject.Properties.Name -contains '@odata.nextLink') {
            $nextUri = $response.'@odata.nextLink'
        }
    } while ($nextUri)

    return , $items
}

# ─────────────────────────────────────────────────────────────────────────────
# Classification and Evaluation
# ─────────────────────────────────────────────────────────────────────────────

Function Get-AppCategory {
    param(
        [Parameter(Mandatory = $true)]
        $ServicePrincipal,

        [string]$HomeTenantId
    )

    $category = 'Application'
    $kind = ''
    $tags = @($ServicePrincipal.tags)

    if ($ServicePrincipal.servicePrincipalType -eq 'ManagedIdentity') {
        $category = 'Managed Identity'
        $alt = @($ServicePrincipal.alternativeNames)
        if ($alt -contains 'isExplicit=False') { $kind = 'System-assigned' }
        elseif ($alt -contains 'isExplicit=True') { $kind = 'User-assigned' }
        else { $kind = 'Could not be confirmed' }
    }
    elseif ($tags -contains 'WindowsAzureActiveDirectoryOnPremApp') {
        $category = 'App Proxy'
    }
    elseif ($ServicePrincipal.appOwnerOrganizationId -and $HomeTenantId -and ("$($ServicePrincipal.appOwnerOrganizationId)" -ne $HomeTenantId)) {
        $category = 'SaaS / Enterprise App'
    }
    elseif ($ServicePrincipal.applicationTemplateId -or $ServicePrincipal.preferredSingleSignOnMode) {
        $category = 'SaaS / Enterprise App'
    }

    return [PSCustomObject]@{
        Category = $category
        Kind     = $kind
    }
}

Function Get-ActivityDate {
    # Strict-mode safe: returns $null when the bucket or its date is missing.
    param($Activity, [string]$BucketName)
    if ($null -eq $Activity) { return $null }
    $bucket = $Activity.PSObject.Properties[$BucketName]
    if ($null -eq $bucket -or $null -eq $bucket.Value) { return $null }
    $dateProp = $bucket.Value.PSObject.Properties['lastSignInDateTime']
    if ($null -eq $dateProp) { return $null }
    return ConvertTo-UtcDateTime $dateProp.Value
}

Function Get-StaleAppRecord {
    param(
        [Parameter(Mandatory = $true)]
        $ServicePrincipal,

        $Activity,

        [Parameter(Mandatory = $true)]
        [datetime]$Cutoff,

        [Parameter(Mandatory = $true)]
        [datetime]$Now,

        [string]$HomeTenantId,

        [string[]]$MicrosoftTenantIds
    )

    $cat = Get-AppCategory -ServicePrincipal $ServicePrincipal -HomeTenantId $HomeTenantId

    $buckets = [ordered]@{
        'Delegated (client)'   = Get-ActivityDate $Activity 'delegatedClientSignInActivity'
        'Delegated (resource)' = Get-ActivityDate $Activity 'delegatedResourceSignInActivity'
        'App-only (client)'    = Get-ActivityDate $Activity 'applicationAuthenticationClientSignInActivity'
        'App-only (resource)'  = Get-ActivityDate $Activity 'applicationAuthenticationResourceSignInActivity'
    }

    $latest = $null
    $source = ''
    foreach ($name in $buckets.Keys) {
        $d = $buckets[$name]
        if ($d -and (-not $latest -or $d -gt $latest)) {
            $latest = $d
            $source = $name
        }
    }
    $overall = Get-ActivityDate $Activity 'lastSignInActivity'
    if ($overall -and (-not $latest -or $overall -gt $latest)) {
        $latest = $overall
        $source = 'Overall activity'
    }

    $created = ConvertTo-UtcDateTime $ServicePrincipal.createdDateTime
    $days = $null
    if ($latest) {
        $days = [int][math]::Floor(($Now - $latest).TotalDays)
        if ($latest -ge $Cutoff) { $status = 'Active' } else { $status = 'Stale' }
    }
    else {
        if ($created -and $created -ge $Cutoff) { $status = 'New (Grace Period)' } else { $status = 'No Sign-In Record' }
    }

    $owner = "$($ServicePrincipal.appOwnerOrganizationId)"
    if ($MicrosoftTenantIds -contains $owner) { $publisher = 'Microsoft' }
    elseif ($HomeTenantId -and $owner -eq $HomeTenantId) { $publisher = 'This tenant' }
    elseif ($owner) { $publisher = 'External' }
    else { $publisher = 'Could not be confirmed' }

    $notesProp = $ServicePrincipal.PSObject.Properties['notes']
    $notes = if ($notesProp -and $notesProp.Value) { ([string]$notesProp.Value).Trim() } else { '' }

    $fmt = 'yyyy-MM-dd HH:mm:ss'
    return [PSCustomObject]@{
        'ObjectId'                  = $ServicePrincipal.id
        'AppId'                     = $ServicePrincipal.appId
        'DisplayName'               = $ServicePrincipal.displayName
        'AppType'                   = $cat.Category
        'ManagedIdentityKind'       = $cat.Kind
        'ServicePrincipalType'      = $ServicePrincipal.servicePrincipalType
        'Publisher'                 = $publisher
        'Notes'                     = $notes
        'AccountEnabled'            = $ServicePrincipal.accountEnabled
        'CreatedUtc'                = if ($created) { $created.ToString($fmt) } else { '' }
        'Status'                    = $status
        'IsStale'                   = ($status -eq 'Stale' -or $status -eq 'No Sign-In Record')
        'DaysSinceLastSignIn'       = $days
        'LastSignInUtc'             = if ($latest) { $latest.ToString($fmt) } else { '' }
        'LastSignInSource'          = $source
        'StatusSource'              = 'Activity report'
        'LastDelegatedClientUtc'    = if ($buckets['Delegated (client)']) { $buckets['Delegated (client)'].ToString($fmt) } else { '' }
        'LastDelegatedResourceUtc'  = if ($buckets['Delegated (resource)']) { $buckets['Delegated (resource)'].ToString($fmt) } else { '' }
        'LastAppOnlyClientUtc'      = if ($buckets['App-only (client)']) { $buckets['App-only (client)'].ToString($fmt) } else { '' }
        'LastAppOnlyResourceUtc'    = if ($buckets['App-only (resource)']) { $buckets['App-only (resource)'].ToString($fmt) } else { '' }
        'LastInteractiveUserUtc'    = ''
        'LastNonInteractiveUserUtc' = ''
        'LastServicePrincipalUtc'   = ''
        'LastManagedIdentityUtc'    = ''
        'LogsCheck'                 = 'Not run'
    }
}

Function Get-StaleSummary {
    param([object[]]$Records)

    $total = @($Records).Count
    $active = @($Records | Where-Object { $_.Status -eq 'Active' }).Count
    $grace = @($Records | Where-Object { $_.Status -eq 'New (Grace Period)' }).Count
    $stale = @($Records | Where-Object { $_.Status -eq 'Stale' }).Count
    $noRecord = @($Records | Where-Object { $_.Status -eq 'No Sign-In Record' }).Count
    $staleTotal = $stale + $noRecord
    $reconciled = @($Records | Where-Object { $_.StatusSource -eq 'Sign-in logs (reconciled)' }).Count
    $enabled = @($Records | Where-Object { $_.AccountEnabled -eq $true }).Count
    $disabled = @($Records | Where-Object { $_.AccountEnabled -eq $false }).Count

    if ($total -gt 0) {
        $score = [math]::Round((($active + $grace) / $total) * 100)
    }
    else {
        $score = 0
    }

    $byType = @()
    if ($total -gt 0) {
        $byType = @($Records | Group-Object AppType | Sort-Object Name | ForEach-Object {
                $typeStale = @($_.Group | Where-Object { $_.IsStale }).Count
                [PSCustomObject]@{
                    Type  = $_.Name
                    Total = $_.Count
                    Stale = $typeStale
                    Pct   = [math]::Round(($typeStale / [math]::Max($_.Count, 1)) * 100, 1)
                }
            })
    }

    $ageBuckets = [ordered]@{
        'No sign-in record' = 0
        'Up to 60 days'     = 0
        '61 - 90 days'      = 0
        '91 - 180 days'     = 0
        '181 - 365 days'    = 0
        'Over 365 days'     = 0
    }
    foreach ($r in @($Records | Where-Object { $_.IsStale })) {
        if ($null -eq $r.DaysSinceLastSignIn) { $ageBuckets['No sign-in record']++ }
        elseif ($r.DaysSinceLastSignIn -le 60) { $ageBuckets['Up to 60 days']++ }
        elseif ($r.DaysSinceLastSignIn -le 90) { $ageBuckets['61 - 90 days']++ }
        elseif ($r.DaysSinceLastSignIn -le 180) { $ageBuckets['91 - 180 days']++ }
        elseif ($r.DaysSinceLastSignIn -le 365) { $ageBuckets['181 - 365 days']++ }
        else { $ageBuckets['Over 365 days']++ }
    }
    $ageList = @()
    foreach ($label in $ageBuckets.Keys) {
        $ageList += [PSCustomObject]@{
            Label = $label
            Count = $ageBuckets[$label]
            Pct   = if ($staleTotal -gt 0) { [math]::Round(($ageBuckets[$label] / $staleTotal) * 100, 1) } else { 0 }
        }
    }

    return @{
        Score      = $score
        Total      = $total
        Active     = $active
        Grace      = $grace
        Stale      = $stale
        NoRecord   = $noRecord
        StaleTotal = $staleTotal
        Reconciled = $reconciled
        Enabled    = $enabled
        Disabled   = $disabled
        ByType     = $byType
        AgeBuckets = $ageList
    }
}

Function Show-StaleInsights {
    param([hashtable]$Summary, [int]$StaleDays)
    if ($Summary.Total -eq 0) { return }

    Write-Host ""
    Write-Host "  Application Hygiene Score: " -NoNewline -ForegroundColor Gray
    $scoreColor = if ($Summary.Score -ge 90) { "Green" }
    elseif ($Summary.Score -ge 70) { "Yellow" }
    elseif ($Summary.Score -ge 50) { "DarkYellow" }
    else { "Red" }
    Write-Host "$($Summary.Score)/100" -ForegroundColor $scoreColor
    $rating = if ($Summary.Score -ge 90) { "Excellent - Very few stale apps" }
    elseif ($Summary.Score -ge 70) { "Good - Some cleanup needed" }
    elseif ($Summary.Score -ge 50) { "Needs Attention - Many stale apps" }
    else { "Critical - Cleanup strongly recommended" }
    Write-Host "  Rating: $rating" -ForegroundColor Gray
    Write-Host ""
    Write-Host "  Application Status (threshold: $StaleDays days):" -ForegroundColor Cyan

    $rows = @(
        @{ Label = 'Active'            ; Count = $Summary.Active   ; Color = 'Green' },
        @{ Label = 'New (Grace Period)'; Count = $Summary.Grace    ; Color = 'Cyan' },
        @{ Label = 'Stale'             ; Count = $Summary.Stale    ; Color = 'Red' },
        @{ Label = 'No Sign-In Record' ; Count = $Summary.NoRecord ; Color = 'DarkYellow' }
    )
    foreach ($row in $rows) {
        Write-Host ("    {0}: " -f $row.Label.PadRight(20)) -NoNewline -ForegroundColor Gray
        Write-Host "$($row.Count) apps " -NoNewline -ForegroundColor $row.Color
        Write-Host "($([math]::Round(($row.Count / $Summary.Total) * 100, 1))%)" -ForegroundColor DarkGray
    }
    Write-Host ""

    if ($Summary.ByType.Count -gt 0) {
        Write-Host "  Stale apps by type:" -ForegroundColor Cyan
        foreach ($t in $Summary.ByType) {
            Write-Host "    • " -NoNewline -ForegroundColor Gray
            Write-Host ("{0}: " -f $t.Type) -NoNewline -ForegroundColor White
            Write-Host "$($t.Stale) of $($t.Total) " -NoNewline -ForegroundColor Yellow
            Write-Host "($($t.Pct)%)" -ForegroundColor DarkGray
        }
        Write-Host ""
    }
}

# ─────────────────────────────────────────────────────────────────────────────
# HTML Report
# ─────────────────────────────────────────────────────────────────────────────

Function Generate-HtmlReport {
    param(
        [hashtable]$SessionInfo,
        [hashtable]$ScanSummary,
        [object[]]$Records,
        [hashtable]$Summary,
        [int]$StaleDays,
        [bool]$DetailedRun,
        [string]$CsvPath,
        [string]$JsonPath,
        [string]$HtmlPath
    )

    # JSON for embedding inside <script>. Escaping < > & stops a display name from
    # closing the script block (PowerShell 7 does not escape these by default).
    $toScriptJson = {
        param($Items)
        $parts = foreach ($item in @($Items)) {
            if ($null -ne $item) { ConvertTo-Json -InputObject $item -Depth 3 -Compress }
        }
        $json = '[' + (@($parts) -join ',') + ']'
        return $json.Replace('<', '<').Replace('>', '>').Replace('&', '&')
    }

    # ---- Recommendations (same conditions and wording as version 1.2) ----
    $staleRecords = @($Records | Where-Object { $_.IsStale })
    $staleProxy = @($staleRecords | Where-Object { $_.AppType -eq 'App Proxy' }).Count
    $staleMi = @($staleRecords | Where-Object { $_.AppType -eq 'Managed Identity' }).Count

    $recos = @()
    if ($Summary.StaleTotal -gt 0) {
        $recos += [PSCustomObject]@{
            severity = 'Critical'; count = $Summary.StaleTotal; filter = 'allstale'
            title = 'Review and retire stale applications'
            desc = "$($Summary.StaleTotal) applications had no sign-in in the last $StaleDays days. Confirm with the owner, disable the service principal first, monitor for a full business cycle, then delete."
        }
    }
    if ($Summary.NoRecord -gt 0) {
        $recos += [PSCustomObject]@{
            severity = 'Warning'; count = $Summary.NoRecord; filter = 'norecord'
            title = 'Investigate applications with no sign-in record'
            desc = "$($Summary.NoRecord) applications have no activity record. They may never have been used, or the activity may sit outside what the report covers. Check ownership and purpose before removal."
        }
    }
    if ($staleProxy -gt 0) {
        $recos += [PSCustomObject]@{
            severity = 'Critical'; count = $staleProxy; filter = 'proxy'
            title = 'Unpublish stale App Proxy applications'
            desc = "$staleProxy stale App Proxy applications still expose internal apps through your tenant. Removing unused publications reduces the external attack surface."
        }
    }
    if ($staleMi -gt 0) {
        $recos += [PSCustomObject]@{
            severity = 'Warning'; count = $staleMi; filter = 'mi'
            title = 'Review stale managed identities with their resource owners'
            desc = "$staleMi stale managed identities were found. System-assigned identities are removed with their Azure resource; user-assigned identities need a separate clean-up. Run with -DetailedSignInTypes to cross-check them against the sign-in logs."
        }
    }
    if (-not $DetailedRun -and $Summary.StaleTotal -gt 0) {
        $recos += [PSCustomObject]@{
            severity = 'Warning'; count = $Summary.StaleTotal; filter = 'allstale'
            title = 'Cross-check stale candidates against the sign-in logs'
            desc = 'Re-run with -DetailedSignInTypes to check interactive, non-interactive, service principal and managed identity sign-ins before deleting anything.'
        }
    }

    $meta = [PSCustomObject]@{
        tenant            = "$($SessionInfo.Tenant)"
        scanDate          = "$($SessionInfo.ScanDate)"
        scope             = "$($SessionInfo.Scope)"
        staleDays         = $StaleDays
        detailed          = $DetailedRun
        score             = [int]$Summary.Score
        total             = $Summary.Total
        active            = $Summary.Active
        grace             = $Summary.Grace
        stale             = $Summary.Stale
        noRecord          = $Summary.NoRecord
        staleTotal        = $Summary.StaleTotal
        reconciled        = $Summary.Reconciled
        enabled           = $Summary.Enabled
        disabled          = $Summary.Disabled
        excludedMicrosoft = $ScanSummary.ExcludedMicrosoft
        excludedDisabled  = $ScanSummary.ExcludedDisabled
        executionTime     = "$($ScanSummary.ExecutionTime)"
        csvPath           = "$CsvPath"
        jsonPath          = "$JsonPath"
        htmlPath          = "$HtmlPath"
    }

    $html = @'
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1.0"/>
<title>Entra ID Stale Application Dashboard</title>
<link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600&family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet"/>
<style>
:root {
  --bg:#0d1117; --surface:#161b22; --surface2:#1c2333; --surface3:#243048;
  --border:#30363d; --border-soft:#1e2840;
  --trust:#2dd4bf; --trust-dim:rgba(45,212,191,.1);
  --risk:#fb7185; --risk-dim:rgba(251,113,133,.1);
  --warn:#fbbf24; --warn-dim:rgba(251,191,36,.1);
  --good:#34d399; --good-dim:rgba(52,211,153,.1);
  --info:#60a5fa; --info-dim:rgba(96,165,250,.1);
  --purple:#a78bfa; --purple-dim:rgba(167,139,250,.1);
  --text:#e6edf3; --muted:#7d8590; --muted2:#adbac7;
  --mono:'JetBrains Mono','Consolas','Courier New',monospace;
  --sans:'Inter','Segoe UI',Tahoma,Geneva,sans-serif;
  --radius:10px; --radius-sm:6px; --shadow:0 4px 24px rgba(0,0,0,.5);
}
body.light-theme {
  --bg:#f6f8fa; --surface:#fff; --surface2:#f0f3f6; --surface3:#e4e9ef;
  --border:#d0d7de; --border-soft:#e2e8f0;
  --trust:#0f9c8c; --trust-dim:rgba(15,156,140,.1);
  --risk:#cf222e; --risk-dim:rgba(207,34,46,.08);
  --warn:#b08000; --warn-dim:rgba(176,128,0,.08);
  --good:#1a7f37; --good-dim:rgba(26,127,55,.08);
  --info:#0969da; --info-dim:rgba(9,105,218,.08);
  --purple:#7c3aed; --purple-dim:rgba(124,58,237,.08);
  --text:#1f2328; --muted:#636c76; --muted2:#424a53;
  --shadow:0 4px 24px rgba(0,0,0,.12);
}
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
html{scroll-behavior:smooth}
body{background:var(--bg);color:var(--text);font-family:var(--sans);font-size:14.5px;line-height:1.6;min-height:100vh;overflow-x:hidden;transition:background .25s,color .25s}

/* ── Sidebar ── */
#sidebar{position:fixed;top:0;left:0;bottom:0;width:240px;background:var(--surface);border-right:1px solid var(--border);display:flex;flex-direction:column;z-index:100;transition:background .25s,border-color .25s}
.sidebar-logo{padding:20px 18px 14px;border-bottom:1px solid var(--border)}
.logo-icon{width:38px;height:38px;border-radius:10px;background:linear-gradient(135deg,var(--trust),#0f7c6e);display:flex;align-items:center;justify-content:center;font-size:18px;margin-bottom:10px;position:relative}
.sidebar-logo h1{font-size:14px;font-weight:700;color:var(--text);letter-spacing:-.01em}
.sidebar-logo p{font-size:11px;color:var(--muted);font-family:var(--mono);margin-top:2px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.tenant-badge{display:inline-block;margin-top:6px;background:var(--trust-dim);color:var(--trust);font-family:var(--mono);font-size:10px;padding:2px 8px;border-radius:20px;border:1px solid rgba(45,212,191,.3)}
.sidebar-nav{flex:1;padding:8px 0;overflow-y:auto}
.nav-section-label{font-size:10px;font-weight:700;letter-spacing:.1em;text-transform:uppercase;color:var(--muted);padding:8px 18px 4px}
.nav-btn{display:flex;align-items:center;gap:10px;width:100%;padding:9px 18px;background:none;border:none;cursor:pointer;color:var(--muted2);font-family:var(--sans);font-size:13.5px;text-align:left;position:relative;transition:all .18s}
.nav-btn .nav-icon{font-size:14px;width:20px;text-align:center;flex-shrink:0}
.nav-btn .nav-badge{margin-left:auto;background:var(--surface3);color:var(--muted2);font-family:var(--mono);font-size:10.5px;padding:1px 7px;border-radius:20px}
.nav-btn .nav-badge.risk{background:var(--risk-dim);color:var(--risk)}
.nav-btn:hover{color:var(--text);background:var(--surface2)}
.nav-btn.active{color:var(--trust);background:var(--trust-dim)}
.nav-btn.active::before{content:'';position:absolute;left:0;top:0;bottom:0;width:3px;background:var(--trust);border-radius:0 2px 2px 0}
.theme-toggle-wrap{padding:10px 14px;border-top:1px solid var(--border)}
.theme-toggle{display:flex;align-items:center;gap:8px;width:100%;padding:8px 12px;background:var(--surface2);border:1px solid var(--border);border-radius:var(--radius-sm);cursor:pointer;color:var(--muted2);font-family:var(--sans);font-size:13px;transition:all .2s}
.theme-toggle:hover{border-color:var(--trust);color:var(--text)}
.toggle-pill{width:34px;height:18px;background:var(--surface3);border-radius:9px;position:relative;transition:background .2s;flex-shrink:0}
.toggle-pill::after{content:'';position:absolute;top:2px;left:2px;width:14px;height:14px;border-radius:50%;background:var(--muted2);transition:transform .2s,background .2s}
body.light-theme .toggle-pill{background:var(--trust)}
body.light-theme .toggle-pill::after{transform:translateX(16px);background:#fff}
.sidebar-footer{padding:10px 18px 12px;border-top:1px solid var(--border);font-size:11px;color:var(--muted);font-family:var(--mono);line-height:1.6}
kbd{display:inline-block;padding:1px 5px;background:var(--surface3);border:1px solid var(--border);border-radius:4px;font-family:var(--mono);font-size:10.5px;color:var(--muted)}

/* ── Main ── */
#main{margin-left:240px;min-height:100vh}
.page{display:none;padding:28px 32px;animation:fadeIn .22s ease}
.page.active{display:block}
@keyframes fadeIn{from{opacity:0;transform:translateY(5px)}to{opacity:1;transform:translateY(0)}}
.page-header{margin-bottom:22px;display:flex;align-items:flex-end;justify-content:space-between;flex-wrap:wrap;gap:12px}
.page-title{font-size:22px;font-weight:700;color:var(--text);letter-spacing:-.01em}
.page-subtitle{color:var(--muted);font-size:12.5px;margin-top:3px}

.btn{display:inline-flex;align-items:center;gap:6px;padding:8px 14px;border-radius:var(--radius-sm);font-size:12.5px;font-family:var(--sans);font-weight:500;cursor:pointer;border:1px solid var(--border);background:var(--surface2);color:var(--muted2);transition:all .2s;white-space:nowrap}
.btn:hover{border-color:var(--trust);color:var(--trust);background:var(--trust-dim)}
.btn-group{display:flex;gap:8px;flex-wrap:wrap}

/* ── ZT Hero ── */
.zt-hero{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:24px 26px;margin-bottom:22px;display:flex;gap:28px;align-items:center;flex-wrap:wrap;position:relative;overflow:hidden}
.zt-hero::before{content:'';position:absolute;top:-60px;right:-60px;width:220px;height:220px;border-radius:50%;background:radial-gradient(circle,var(--trust-dim),transparent 70%);pointer-events:none}
.zt-gauge-wrap{position:relative;width:144px;height:144px;flex-shrink:0}
.zt-gauge-wrap svg{width:144px;height:144px}
.zt-gauge-center{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center}
.zt-score-num{font-size:38px;font-weight:700;line-height:1;font-family:var(--mono)}
.zt-score-max{font-size:10.5px;color:var(--muted);margin-top:2px}
.zt-info{flex:1;min-width:240px}
.zt-info h2{font-size:17px;font-weight:700;margin-bottom:5px}
.zt-info p{color:var(--muted2);font-size:13px;max-width:520px}
.zt-rating-chip{display:inline-flex;align-items:center;gap:6px;margin-top:9px;padding:4px 12px;border-radius:20px;font-size:12px;font-weight:600;font-family:var(--mono)}
.exposure-row{margin-top:16px;max-width:540px}
.exposure-label{font-size:11px;color:var(--muted);margin-bottom:5px}
.exposure-bar{display:flex;height:12px;border-radius:6px;overflow:hidden;gap:1px}
.exposure-seg{height:100%;transition:width 1s cubic-bezier(.4,0,.2,1);min-width:2px}
.exposure-legend{display:flex;gap:14px;margin-top:8px;flex-wrap:wrap;font-size:11.5px;color:var(--muted2)}
.exposure-legend span{display:inline-flex;align-items:center;gap:5px}
.exposure-dot{width:8px;height:8px;border-radius:50%;display:inline-block;flex-shrink:0}

/* ── Stat cards ── */
.stats-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(160px,1fr));gap:12px;margin-bottom:22px}
.stat-card{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:15px 17px;position:relative;overflow:hidden;transition:transform .2s,border-color .2s}
.stat-card:hover{transform:translateY(-2px)}
.stat-icon{font-size:19px;margin-bottom:8px}
.stat-value{font-size:26px;font-weight:700;color:var(--text);line-height:1;font-family:var(--mono)}
.stat-label{color:var(--muted);font-size:11.5px;margin-top:4px}
.stat-card.c-trust{border-top:2px solid var(--trust)}
.stat-card.c-good{border-top:2px solid var(--good)}
.stat-card.c-warn{border-top:2px solid var(--warn)}
.stat-card.c-risk{border-top:2px solid var(--risk)}
.stat-card.c-info{border-top:2px solid var(--info)}
.stat-card.c-purple{border-top:2px solid var(--purple)}

/* ── Defense Layer Stack ── */
.layer-stack-panel{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:20px 22px;margin-bottom:22px}
.layer-stack-head{display:flex;justify-content:space-between;align-items:baseline;margin-bottom:3px;flex-wrap:wrap;gap:8px}
.layer-stack-head h3{font-size:15px;font-weight:700}
.layer-stack-sub{font-size:11.5px;color:var(--muted);margin-bottom:16px}
.layer-row{display:grid;grid-template-columns:40px 200px 1fr 54px;align-items:center;gap:12px;margin-bottom:9px;cursor:pointer;padding:5px 6px;border-radius:var(--radius-sm);transition:background .15s}
.layer-row:hover{background:var(--surface2)}
.layer-weight{font-family:var(--mono);font-size:10.5px;color:var(--muted);text-align:center;background:var(--surface3);border-radius:5px;padding:3px 2px;line-height:1.3}
.layer-label{font-size:12.5px;color:var(--muted2);font-weight:500;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.layer-track{height:14px;background:var(--surface3);border-radius:7px;overflow:hidden;position:relative}
.layer-fill{height:100%;border-radius:7px;transition:width 1.1s cubic-bezier(.4,0,.2,1)}
.layer-pct{font-family:var(--mono);font-size:12px;color:var(--muted2);text-align:right;white-space:nowrap}

/* ── Panels & charts ── */
.section-title{font-size:14.5px;font-weight:700;margin-bottom:12px;color:var(--text);display:flex;align-items:center;gap:8px}
.chart-grid{display:grid;grid-template-columns:1fr 1fr;gap:18px;margin-bottom:22px}
@media(max-width:920px){.chart-grid{grid-template-columns:1fr}}
.panel{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:18px}
.list-row{display:flex;align-items:center;gap:10px;padding:9px 0;border-bottom:1px solid var(--border-soft);cursor:pointer}
.list-row:last-child{border-bottom:none}
.list-row:hover .lr-name{color:var(--trust)}
.lr-name{font-family:var(--mono);font-size:12.5px;color:var(--muted2);flex:1;min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-weight:500}
.score-pill{font-family:var(--mono);font-size:11px;padding:2px 9px;border-radius:20px;font-weight:700;flex-shrink:0}

/* ── Classification color tokens ── */
.cls-Excellent{color:var(--good)}
.bg-Excellent{background:var(--good-dim);border:1px solid rgba(52,211,153,.3)}
.cls-Good{color:var(--trust)}
.bg-Good{background:var(--trust-dim);border:1px solid rgba(45,212,191,.3)}
.cls-NeedsAttention{color:var(--warn)}
.bg-NeedsAttention{background:var(--warn-dim);border:1px solid rgba(251,191,36,.3)}
.cls-Critical{color:var(--risk)}
.bg-Critical{background:var(--risk-dim);border:1px solid rgba(251,113,133,.3)}
.sev-Critical{color:var(--risk)}
.sev-High{color:var(--risk)}
.sev-Medium{color:var(--warn)}
.sev-Low{color:var(--info)}

/* ── Table ── */
.toolbar{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;align-items:center}
.search-wrap{flex:1;min-width:200px;position:relative}
.search-wrap .icon{position:absolute;left:11px;top:50%;transform:translateY(-50%);color:var(--muted);font-size:13px;pointer-events:none}
input[type=text],select{background:var(--surface);border:1px solid var(--border);color:var(--text);border-radius:var(--radius-sm);font-family:var(--sans);font-size:13.5px;padding:8px 11px;outline:none;transition:border-color .2s}
input[type=text]{padding-left:34px;width:100%}
input[type=text]:focus,select:focus{border-color:var(--trust)}
select{cursor:pointer}
select option{background:var(--surface2)}
.result-count{color:var(--muted);font-size:12.5px;flex-shrink:0}
.apps-table{width:100%;border-collapse:collapse}
.apps-table thead th{text-align:left;font-family:var(--sans);font-size:10.5px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;color:var(--muted);padding:9px 12px;border-bottom:1px solid var(--border);cursor:pointer;user-select:none;white-space:nowrap}
.apps-table thead th:hover{color:var(--text)}
.apps-table thead th.sort-active{color:var(--trust)}
.sort-arrow{margin-left:4px;opacity:.4;font-size:10px}
.sort-active .sort-arrow{opacity:1}
.apps-table tbody tr{border-bottom:1px solid var(--border-soft);cursor:pointer;transition:background .15s}
.apps-table tbody tr:hover{background:var(--surface2)}
.apps-table tbody td{padding:9px 12px;vertical-align:middle;font-size:13px}
.td-name{font-family:var(--mono);font-size:12.5px;color:var(--text);font-weight:600}
.td-meta{color:var(--muted);font-family:var(--mono);font-size:11.5px;white-space:nowrap}
.auth-badge{display:inline-block;padding:2px 9px;border-radius:20px;font-family:var(--mono);font-size:10.5px;font-weight:500}
.score-bar-mini{width:60px;height:6px;background:var(--surface3);border-radius:3px;overflow:hidden;display:inline-block;vertical-align:middle;margin-right:6px}
.score-bar-mini-fill{height:100%;border-radius:3px}
.bool-dot{display:inline-block;width:7px;height:7px;border-radius:50%}
.pagination{display:flex;gap:5px;align-items:center;justify-content:center;flex-wrap:wrap}
.page-btn{background:var(--surface);border:1px solid var(--border);color:var(--muted2);font-family:var(--mono);font-size:12px;padding:5px 10px;border-radius:var(--radius-sm);cursor:pointer;transition:all .2s}
.page-btn:hover{border-color:var(--trust);color:var(--trust)}
.page-btn.active{background:var(--trust);border-color:var(--trust);color:#0a2e29}
.page-btn:disabled{opacity:.35;cursor:default}

/* ── Detail Drawer ── */
#detailPanel{position:fixed;inset:0;z-index:500;display:none}
#detailPanel.open{display:flex}
#detailBackdrop{position:absolute;inset:0;background:rgba(0,0,0,.6);backdrop-filter:blur(4px)}
#detailDrawer{position:relative;margin-left:auto;width:min(680px,100vw);height:100vh;background:var(--surface);border-left:1px solid var(--border);overflow-y:auto;padding:24px;animation:slideIn .25s ease;display:flex;flex-direction:column}
@keyframes slideIn{from{transform:translateX(40px);opacity:0}to{transform:translateX(0);opacity:1}}
.detail-toolbar{display:flex;align-items:center;gap:8px;margin-bottom:18px;flex-shrink:0}
#detailPrevBtn,#detailNextBtn{padding:6px 12px;font-size:12px}
#detailClose{margin-left:auto;background:var(--surface3);border:none;color:var(--muted2);width:30px;height:30px;border-radius:50%;cursor:pointer;font-size:15px;display:flex;align-items:center;justify-content:center;transition:all .2s}
#detailClose:hover{background:var(--risk);color:#fff}
#detailContent{flex:1;overflow-y:auto}
.detail-app-header{margin-bottom:18px;display:flex;align-items:flex-start;gap:16px}
.detail-score-wrap{flex-shrink:0;width:68px;height:68px;position:relative}
.detail-score-wrap svg{width:68px;height:68px}
.detail-score-center{position:absolute;inset:0;display:flex;align-items:center;justify-content:center;font-family:var(--mono);font-weight:700;font-size:16px}
.detail-app-name{font-size:16px;font-weight:700;color:var(--text);word-break:break-word}
.detail-app-id{font-family:var(--mono);font-size:11px;color:var(--muted);margin-top:4px;word-break:break-all}
.detail-meta-row{display:flex;gap:8px;flex-wrap:wrap;margin:12px 0}
.detail-chip{background:var(--surface2);border:1px solid var(--border);border-radius:20px;padding:3px 10px;font-size:11.5px;color:var(--muted2);font-family:var(--mono)}
.detail-section{margin-top:18px}
.detail-section-title{font-size:11px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;color:var(--muted);margin-bottom:9px;padding-bottom:5px;border-bottom:1px solid var(--border)}
.finding-card{border-radius:var(--radius-sm);padding:10px 13px;margin-bottom:7px;border:1px solid var(--border)}
.finding-head{display:flex;align-items:flex-start;gap:9px;margin-bottom:4px}
.finding-sev-badge{font-family:var(--mono);font-size:10px;padding:2px 7px;border-radius:10px;font-weight:700;flex-shrink:0;margin-top:2px}
.finding-title{font-size:13px;font-weight:600;flex:1}
.finding-points{font-family:var(--mono);font-size:11.5px;font-weight:700;flex-shrink:0;white-space:nowrap}
.finding-detail{font-size:12.5px;color:var(--muted2);line-height:1.55;margin-top:2px}
.factor-grid{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:4px}
.factor-chip{display:flex;align-items:center;gap:7px;background:var(--surface2);border:1px solid var(--border);border-radius:var(--radius-sm);padding:7px 10px;font-size:11.5px}
.factor-chip .fc-icon{font-size:13px;flex-shrink:0}
.factor-chip .fc-label{flex:1;color:var(--muted2);font-size:11px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.url-row{display:flex;align-items:center;gap:8px;padding:6px 0;border-bottom:1px solid var(--border-soft)}
.url-row:last-child{border-bottom:none}
.url-label{font-size:11px;color:var(--muted);width:100px;flex-shrink:0}
.url-val{font-family:var(--mono);font-size:11.5px;color:var(--trust);flex:1;word-break:break-all}

/* ── Findings page ── */
.severity-section{margin-bottom:24px}
.severity-head{display:flex;align-items:center;gap:10px;margin-bottom:13px}
.severity-badge{font-family:var(--mono);font-size:11px;padding:4px 12px;border-radius:20px;font-weight:700;letter-spacing:.03em}
.severity-count{font-size:12.5px;color:var(--muted)}
.finding-group{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:16px 18px;margin-bottom:10px}
.finding-group-head{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;flex-wrap:wrap}
.finding-group-title{font-size:14px;font-weight:600}
.finding-group-desc{font-size:12.5px;color:var(--muted2);margin-top:5px;max-width:600px;line-height:1.55}
.finding-group-impact{font-family:var(--mono);font-size:11.5px;font-weight:700;flex-shrink:0;white-space:nowrap}
.affected-apps-toggle{font-size:12px;color:var(--trust);cursor:pointer;margin-top:11px;display:inline-flex;align-items:center;gap:5px;user-select:none}
.affected-apps-list{display:none;flex-wrap:wrap;gap:6px;margin-top:9px}
.affected-apps-list.open{display:flex}
.affected-app-chip{font-family:var(--mono);font-size:11px;background:var(--surface2);border:1px solid var(--border);border-radius:6px;padding:3px 9px;cursor:pointer;transition:all .15s}
.affected-app-chip:hover{border-color:var(--trust);color:var(--trust)}

/* ── Recommendations ── */
.reco-card{background:var(--surface);border:1px solid var(--border);border-left:3px solid var(--border);border-radius:var(--radius);padding:18px 20px;margin-bottom:12px;transition:border-color .2s}
.reco-card.pri-Critical{border-left-color:var(--risk)}
.reco-card.pri-High{border-left-color:var(--risk)}
.reco-card.pri-Medium{border-left-color:var(--warn)}
.reco-card.pri-Low{border-left-color:var(--info)}
.reco-rank{font-family:var(--mono);font-size:11px;color:var(--muted);margin-bottom:5px;display:flex;align-items:center;gap:8px}
.reco-sev-dot{width:7px;height:7px;border-radius:50%;display:inline-block;flex-shrink:0}
.reco-title{font-size:14.5px;font-weight:700;margin-bottom:6px}
.reco-desc{font-size:12.5px;color:var(--muted2);line-height:1.6;margin-bottom:12px}
.reco-meta{display:flex;gap:9px;flex-wrap:wrap;margin-bottom:10px}
.reco-meta-chip{font-size:11px;font-family:var(--mono);background:var(--surface2);border:1px solid var(--border);border-radius:20px;padding:3px 10px;color:var(--muted2)}
.reco-action{background:var(--trust-dim);border:1px solid rgba(45,212,191,.3);border-radius:var(--radius-sm);padding:10px 13px;font-size:12.5px;color:var(--trust);line-height:1.6}
.reco-action code{font-family:var(--mono);font-size:11.5px;background:rgba(45,212,191,.08);padding:1px 5px;border-radius:3px}

/* ── Explorer ── */
.explorer-tabs{display:flex;gap:6px;background:var(--surface2);border:1px solid var(--border);border-radius:var(--radius-sm);padding:3px;width:fit-content;margin-bottom:18px}
.explorer-tab{padding:6px 15px;border-radius:5px;font-size:13px;cursor:pointer;color:var(--muted2);transition:all .15s;font-weight:500;border:none;background:none;font-family:var(--sans)}
.explorer-tab.active{background:var(--trust);color:#0a2e29}
.facet-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(290px,1fr));gap:14px}
.facet-card{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);overflow:hidden;transition:border-color .2s}
.facet-card:hover{border-color:var(--trust)}
.facet-card-head{display:flex;align-items:center;justify-content:space-between;padding:12px 15px;border-bottom:1px solid var(--border);background:var(--surface2)}
.facet-card-head .fname{font-family:var(--mono);font-size:13px;font-weight:600}
.facet-card-head .fcount{font-size:11px;background:var(--surface3);border-radius:20px;padding:2px 8px;color:var(--muted2)}
.facet-apps{padding:5px 7px;max-height:260px;overflow-y:auto}
.facet-app-row{display:flex;align-items:center;gap:8px;padding:7px 8px;border-radius:var(--radius-sm);cursor:pointer;transition:background .15s}
.facet-app-row:hover{background:var(--surface2)}
.facet-app-name{font-family:var(--mono);font-size:12px;color:var(--muted2);flex:1;min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}

/* ── Analytics ── */
.analytics-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:16px;margin-bottom:18px}
.analytics-panel{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:18px}
.bucket-row{display:flex;align-items:center;gap:10px;margin-bottom:10px}
.bucket-label{font-size:12px;color:var(--muted2);width:90px;flex-shrink:0;font-family:var(--mono)}
.bucket-bar{flex:1;height:16px;background:var(--surface3);border-radius:4px;overflow:hidden}
.bucket-fill{height:100%;border-radius:4px;transition:width .9s ease}
.bucket-count{font-family:var(--mono);font-size:11.5px;color:var(--muted);width:24px;text-align:right;flex-shrink:0}
.coverage-row{display:flex;align-items:center;gap:10px;margin-bottom:9px}
.coverage-label{font-size:12px;color:var(--muted2);width:160px;flex-shrink:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.coverage-bar{flex:1;height:10px;background:var(--surface3);border-radius:5px;overflow:hidden}
.coverage-fill{height:100%;border-radius:5px;transition:width .9s ease}
.coverage-pct{font-family:var(--mono);font-size:11.5px;color:var(--muted);width:85px;text-align:right;flex-shrink:0}
.callout{background:var(--surface2);border:1px solid var(--border);border-left:3px solid var(--info);border-radius:var(--radius-sm);padding:12px 15px;margin-bottom:10px;font-size:12.5px;color:var(--muted2);line-height:1.65}
.callout strong{color:var(--text)}
.callout.warn{border-left-color:var(--warn)}
.callout.risk{border-left-color:var(--risk)}
.callout.good{border-left-color:var(--good)}

/* ── Raw Data ── */
.raw-table-wrap{overflow-x:auto;border:1px solid var(--border);border-radius:var(--radius)}
.raw-table{border-collapse:collapse;font-family:var(--mono);font-size:11px;white-space:nowrap;width:100%;min-width:100%}
.raw-table thead th{position:sticky;top:0;background:var(--surface2);text-align:left;padding:9px 12px;border-bottom:1px solid var(--border);color:var(--muted);font-weight:600;z-index:2}
.raw-table tbody td{padding:8px 12px;border-bottom:1px solid var(--border-soft);color:var(--muted2)}
.raw-table tbody tr:hover{background:var(--surface2)}
.raw-table tbody td:first-child{position:sticky;left:0;background:var(--surface);color:var(--text);font-weight:600;border-right:1px solid var(--border)}
.raw-table tbody tr:hover td:first-child{background:var(--surface2)}

/* ── Toast ── */
#toast{position:fixed;bottom:22px;right:22px;z-index:9999;background:var(--surface);border:1px solid var(--border);border-radius:var(--radius-sm);padding:10px 16px;font-size:13px;color:var(--text);box-shadow:var(--shadow);display:flex;align-items:center;gap:8px;transform:translateY(80px);opacity:0;transition:transform .3s ease,opacity .3s ease;pointer-events:none}
#toast.show{transform:translateY(0);opacity:1}

::-webkit-scrollbar{width:6px;height:6px}
::-webkit-scrollbar-track{background:transparent}
::-webkit-scrollbar-thumb{background:var(--surface3);border-radius:3px}
::-webkit-scrollbar-thumb:hover{background:var(--muted)}

@media(max-width:768px){#sidebar{transform:translateX(-240px);transition:transform .3s}#sidebar.open{transform:translateX(0)}#main{margin-left:0}.page{padding:18px}#menuToggle{display:flex}.chart-grid{grid-template-columns:1fr}.layer-row{grid-template-columns:36px 1fr 44px;}.layer-track{display:none}}
#menuToggle{display:none;position:fixed;top:12px;left:12px;z-index:200;background:var(--surface);border:1px solid var(--border);border-radius:var(--radius-sm);padding:7px 10px;cursor:pointer;color:var(--text)}
/* ── Stale scanner additions ── */
.cls-Active{color:var(--good)} .bg-Active{background:var(--good-dim);border:1px solid var(--good)}
.cls-New{color:var(--info)} .bg-New{background:var(--info-dim);border:1px solid var(--info)}
.cls-Stale{color:var(--risk)} .bg-Stale{background:var(--risk-dim);border:1px solid var(--risk)}
.cls-NoRecord{color:var(--warn)} .bg-NoRecord{background:var(--warn-dim);border:1px solid var(--warn)}
.score-pill{white-space:nowrap}
.auth-badge{background:var(--info-dim);color:var(--info);white-space:nowrap}
.table-scroll{overflow-x:auto}
.raw-table-wrap{max-height:70vh;overflow:auto}
.url-label.wide{width:160px}
.coverage-label{width:140px}
.coverage-pct{width:36px}
.days-ring{border:5px solid;border-radius:50%;display:flex;flex-direction:column;align-items:center;justify-content:center;font-family:var(--mono);font-weight:700;font-size:16px;line-height:1.1;width:76px;height:76px}
.days-ring small{font-size:8.5px;color:var(--muted);font-weight:500}
.empty{color:var(--muted);font-size:13px;padding:10px 0}
.empty.big{text-align:center;padding:48px}
@media print{#sidebar,#menuToggle,.toolbar,.btn-group,#toast{display:none!important}#main{margin-left:0}.table-scroll,.raw-table-wrap,.facet-apps{max-height:none;overflow:visible}}
</style>
</head>
<body>

<button id="menuToggle" onclick="document.getElementById('sidebar').classList.toggle('open')">☰</button>

<nav id="sidebar">
  <div class="sidebar-logo">
    <div class="logo-icon">🕸</div>
    <h1>Stale App Scanner</h1>
    <p title="__TENANT__">__TENANT__</p>
    <span class="tenant-badge">Entra ID · v1.4</span>
  </div>
  <div class="sidebar-nav">
    <div class="nav-section-label">Navigation</div>
    <button class="nav-btn active" id="nav-overview" onclick="showPage('overview')"><span class="nav-icon">◈</span> Overview</button>
    <button class="nav-btn" id="nav-apps" onclick="showPage('apps')"><span class="nav-icon">▤</span> All Apps <span class="nav-badge">__APPCOUNT__</span></button>
    <button class="nav-btn" id="nav-findings" onclick="showPage('findings')"><span class="nav-icon">⚠</span> Stale Findings <span class="nav-badge risk">__STALECOUNT__</span></button>
    <button class="nav-btn" id="nav-recommendations" onclick="showPage('recommendations')"><span class="nav-icon">✓</span> Recommendations</button>
    <button class="nav-btn" id="nav-explorer" onclick="showPage('explorer')"><span class="nav-icon">⊞</span> Explorer</button>
    <button class="nav-btn" id="nav-analytics" onclick="showPage('analytics')"><span class="nav-icon">▣</span> Analytics</button>
    <button class="nav-btn" id="nav-rawdata" onclick="showPage('rawdata')"><span class="nav-icon">▦</span> Raw Data</button>
  </div>
  <div class="theme-toggle-wrap">
    <button class="theme-toggle" onclick="toggleTheme()">
      <span id="themeIcon">🌙</span>
      <span id="themeLabel" style="flex:1;text-align:left">Dark Mode</span>
      <span class="toggle-pill"></span>
    </button>
  </div>
  <div class="sidebar-footer">
    Generated<br>__GENERATEDAT__<br>
    <span style="color:var(--trust)">⌨</span> <kbd>/</kbd> search &nbsp; <kbd>Esc</kbd> close
  </div>
</nav>

<main id="main">

<section id="page-overview" class="page active">
  <div class="page-header">
    <div>
      <div class="page-title">Application Hygiene Overview</div>
      <div class="page-subtitle" id="overviewSub"></div>
    </div>
    <div class="btn-group">
      <button class="btn" onclick="exportCSV(false)">⬇ Export CSV</button>
      <button class="btn" onclick="exportJSON(false)">⬇ Export JSON</button>
    </div>
  </div>

  <div class="zt-hero">
    <div class="zt-gauge-wrap">
      <svg viewBox="0 0 144 144">
        <circle cx="72" cy="72" r="58" fill="none" stroke="var(--surface3)" stroke-width="12"/>
        <circle cx="72" cy="72" r="58" fill="none" stroke="var(--trust)" stroke-width="12"
          stroke-dasharray="364.42" stroke-dashoffset="364.42" stroke-linecap="round"
          transform="rotate(-90 72 72)" id="scoreArc" style="transition:stroke-dashoffset 1.3s cubic-bezier(.4,0,.2,1)"/>
      </svg>
      <div class="zt-gauge-center">
        <span class="zt-score-num" id="scoreNum">0</span>
        <span class="zt-score-max">/ 100</span>
      </div>
    </div>
    <div class="zt-info">
      <h2>Application Hygiene Score</h2>
      <p id="scoreText"></p>
      <span class="zt-rating-chip" id="ratingChip"></span>
      <div class="exposure-row">
        <div class="exposure-label">Application status breakdown</div>
        <div class="exposure-bar" id="exposureBar"></div>
        <div class="exposure-legend" id="exposureLegend"></div>
      </div>
    </div>
  </div>

  <div class="stats-grid" id="overviewStats"></div>

  <div class="layer-stack-panel">
    <div class="layer-stack-head">
      <h3>🧩 Stale Rate by App Type</h3>
      <span style="font-size:11.5px;color:var(--muted)">share of each type that is stale</span>
    </div>
    <div class="layer-stack-sub">Click any row to open the stale apps of that type</div>
    <div id="layerStack"></div>
  </div>

  <div class="chart-grid">
    <div class="panel">
      <div class="section-title">🔴 Longest Idle Apps</div>
      <div id="idleList"></div>
    </div>
    <div class="panel">
      <div class="section-title">🟢 Most Recently Active</div>
      <div id="recentList"></div>
    </div>
  </div>

  <div class="panel">
    <div class="section-title">📁 Session and Output Files</div>
    <div id="sessionRows"></div>
  </div>
</section>

<section id="page-apps" class="page">
  <div class="page-header">
    <div>
      <div class="page-title">All Applications</div>
      <div class="page-subtitle">Every evaluated application. Click a row for its sign-in detail</div>
    </div>
    <div class="btn-group">
      <button class="btn" onclick="exportCSV(true)">⬇ Export Filtered CSV</button>
      <button class="btn" onclick="exportJSON(true)">⬇ Export Filtered JSON</button>
    </div>
  </div>
  <div class="toolbar">
    <div class="search-wrap">
      <span class="icon">🔎</span>
      <input type="text" id="tableSearch" placeholder="Search name, app ID, type, notes… (press / to focus)" oninput="filterTable()"/>
    </div>
    <select id="statusFilter" onchange="filterTable()">
      <option value="">All Statuses</option>
      <option value="allstale">All Stale Candidates</option>
      <option value="Stale">Stale</option>
      <option value="No Sign-In Record">No Sign-In Record</option>
      <option value="Active">Active</option>
      <option value="New (Grace Period)">New (Grace Period)</option>
    </select>
    <select id="typeFilter" onchange="filterTable()"><option value="">All Types</option></select>
    <select id="enabledFilter" onchange="filterTable()">
      <option value="">Enabled and Disabled</option>
      <option value="true">Enabled</option>
      <option value="false">Disabled</option>
    </select>
    <div style="display:flex;align-items:center;gap:6px;font-size:12px;color:var(--muted)">
      Show <select id="pageSizeSelect" onchange="changePageSize()" style="padding:5px 8px;font-size:12px"><option>20</option><option>50</option><option>100</option></select>
    </div>
    <span class="result-count" id="resultCount"></span>
  </div>
  <div class="table-scroll">
    <table class="apps-table">
      <thead><tr>
        <th data-col="name" onclick="sortByCol('name')">Application <span class="sort-arrow">↕</span></th>
        <th data-col="type" onclick="sortByCol('type')">Type <span class="sort-arrow">↕</span></th>
        <th data-col="status" onclick="sortByCol('status')">Status <span class="sort-arrow">↕</span></th>
        <th data-col="last" onclick="sortByCol('last')">Last Sign-In (UTC) <span class="sort-arrow">↕</span></th>
        <th data-col="days" onclick="sortByCol('days')">Days Idle <span class="sort-arrow">↕</span></th>
        <th>Activity Source</th>
        <th>Enabled</th>
      </tr></thead>
      <tbody id="appsTableBody"></tbody>
    </table>
  </div>
  <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;margin-top:12px">
    <span id="pageInfo" style="font-size:12px;color:var(--muted)"></span>
    <div class="pagination" id="pagination"></div>
  </div>
</section>

<section id="page-findings" class="page">
  <div class="page-header">
    <div>
      <div class="page-title">Stale Findings</div>
      <div class="page-subtitle">Stale candidates grouped by idle age. Click an app chip to open its detail</div>
    </div>
  </div>
  <div id="findingsContainer"></div>
</section>

<section id="page-recommendations" class="page">
  <div class="page-header">
    <div>
      <div class="page-title">Recommendations</div>
      <div class="page-subtitle">Clean-up actions based on this scan</div>
    </div>
    <div class="btn-group"><button class="btn" onclick="exportRecommendationsCSV()">⬇ Export Plan as CSV</button></div>
  </div>
  <div id="recommendationsContainer"></div>
</section>

<section id="page-explorer" class="page">
  <div class="page-header">
    <div>
      <div class="page-title">Application Explorer</div>
      <div class="page-subtitle">Browse apps grouped by app type, status or publisher</div>
    </div>
  </div>
  <div class="explorer-tabs">
    <button class="explorer-tab active" data-group="AppType" onclick="setExplorerGroup(this)">App Type</button>
    <button class="explorer-tab" data-group="Status" onclick="setExplorerGroup(this)">Status</button>
    <button class="explorer-tab" data-group="Publisher" onclick="setExplorerGroup(this)">Publisher</button>
  </div>
  <div class="facet-grid" id="facetGrid"></div>
</section>

<section id="page-analytics" class="page">
  <div class="page-header">
    <div>
      <div class="page-title">Analytics</div>
      <div class="page-subtitle">Status, idle age, publisher and activity source across the scan</div>
    </div>
  </div>
  <div class="analytics-grid">
    <div class="analytics-panel"><div class="section-title">📊 Status Distribution</div><div id="statusBreakdown"></div></div>
    <div class="analytics-panel"><div class="section-title">⏳ Stale Age Distribution</div><div id="ageBreakdown"></div></div>
  </div>
  <div class="analytics-grid">
    <div class="analytics-panel"><div class="section-title">🏢 Publisher Breakdown</div><div id="publisherBreakdown"></div></div>
    <div class="analytics-panel"><div class="section-title">🔗 Last Activity Source</div><div id="sourceBreakdown"></div></div>
  </div>
  <div class="panel"><div class="section-title">📡 Reading These Results</div><div id="callouts"></div></div>
</section>

<section id="page-rawdata" class="page">
  <div class="page-header">
    <div>
      <div class="page-title">Raw Data</div>
      <div class="page-subtitle">Every field of every evaluated application, for audit and export</div>
    </div>
    <div class="btn-group"><button class="btn" onclick="exportRawCSV()">⬇ Export Raw CSV</button></div>
  </div>
  <div class="toolbar">
    <div class="search-wrap">
      <span class="icon">🔎</span>
      <input type="text" id="rawSearch" placeholder="Search raw data…" oninput="renderRawTable()"/>
    </div>
    <span class="result-count" id="rawResultCount"></span>
  </div>
  <div class="raw-table-wrap"><table class="raw-table" id="rawTable"></table></div>
</section>

</main>

<div id="detailPanel">
  <div id="detailBackdrop" onclick="closeDetail()"></div>
  <div id="detailDrawer">
    <div class="detail-toolbar">
      <button class="btn" id="detailPrevBtn" onclick="navigateDetail(-1)">‹ Prev</button>
      <button class="btn" id="detailNextBtn" onclick="navigateDetail(1)">Next ›</button>
      <button class="btn" onclick="copyDetail('DisplayName')">📋 Copy Name</button>
      <button class="btn" onclick="copyDetail('AppId')">📋 Copy App ID</button>
      <button id="detailClose" onclick="closeDetail()" title="Close (Esc)">✕</button>
    </div>
    <div id="detailContent"></div>
  </div>
</div>

<div id="toast"><span id="toastIcon">✅</span><span id="toastMsg">Done</span></div>

<script>
const META        = __META_JSON__[0];
const RECOS       = __RECOS_JSON__;
const TYPE_STATS  = __TYPE_JSON__;
const AGE_STATS   = __AGE_JSON__;
const APPS        = __APPS_JSON__;

const STATUS = {
  'Active':             {cls:'Active',  col:'var(--good)'},
  'New (Grace Period)': {cls:'New',     col:'var(--info)'},
  'Stale':              {cls:'Stale',   col:'var(--risk)'},
  'No Sign-In Record':  {cls:'NoRecord',col:'var(--warn)'}
};
const PALETTE = ['var(--trust)','var(--info)','var(--purple)','var(--good)','var(--warn)','var(--risk)'];

function $id(i){return document.getElementById(i);}
function escH(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');}
function statusMeta(s){return STATUS[s]||{cls:'New',col:'var(--muted)'};}
function statusPill(s){return `<span class="score-pill cls-${statusMeta(s).cls} bg-${statusMeta(s).cls}">${escH(s)}</span>`;}
function dot(a){return `<span class="bool-dot" style="background:${statusMeta(a.Status).col};flex-shrink:0"></span>`;}
function daysText(a){return a.DaysSinceLastSignIn==null?'–':a.DaysSinceLastSignIn+'d';}
// No record on a stale app ranks as most idle; a new app with no record ranks as least idle
function idleKey(a){return a.DaysSinceLastSignIn==null?(a.IsStale?999999:-1):a.DaysSinceLastSignIn;}
function enabledText(a){return a.AccountEnabled===true?'Enabled':a.AccountEnabled===false?'Disabled':'Unknown';}
function plural(n){return n+' app'+(n!==1?'s':'');}

// Same age boundaries as Get-StaleSummary
function ageIndex(a){
  const d=a.DaysSinceLastSignIn;
  if(d==null) return 0;
  return d<=60?1:d<=90?2:d<=180?3:d<=365?4:5;
}

let _toastT;
function showToast(msg,icon='✅'){
  $id('toastMsg').textContent=msg; $id('toastIcon').textContent=icon;
  $id('toast').classList.add('show');
  clearTimeout(_toastT);
  _toastT=setTimeout(()=>$id('toast').classList.remove('show'),2600);
}

function applyTheme(light){
  document.body.classList.toggle('light-theme',light);
  $id('themeIcon').textContent=light?'☀️':'🌙';
  $id('themeLabel').textContent=light?'Light Mode':'Dark Mode';
}
function toggleTheme(){
  const light=!document.body.classList.contains('light-theme');
  applyTheme(light);
  try{localStorage.setItem('ps-stale-theme',light?'light':'dark');}catch(e){}
}
try{if(localStorage.getItem('ps-stale-theme')==='light') applyTheme(true);}catch(e){}

function showPage(id){
  document.querySelectorAll('.page').forEach(p=>p.classList.toggle('active',p.id==='page-'+id));
  document.querySelectorAll('.nav-btn').forEach(b=>b.classList.toggle('active',b.id==='nav-'+id));
  $id('sidebar').classList.remove('open');
  window.scrollTo(0,0);
}

function animateBars(){
  requestAnimationFrame(()=>requestAnimationFrame(()=>{
    document.querySelectorAll('[data-pct]').forEach(el=>{el.style.width=el.dataset.pct+'%';});
  }));
}

// ── Overview ──
(function buildOverview(){
  const s=META.score;
  const col=s>=90?'var(--good)':s>=70?'var(--trust)':s>=50?'var(--warn)':'var(--risk)';
  const label=s>=90?'Excellent':s>=70?'Good':s>=50?'Needs Attention':'Critical';
  $id('overviewSub').textContent=`Applications with no sign-in activity for ${META.staleDays} days or more`;
  $id('scoreArc').style.stroke=col; $id('scoreNum').style.color=col; $id('scoreNum').textContent=s;
  requestAnimationFrame(()=>requestAnimationFrame(()=>{$id('scoreArc').style.strokeDashoffset=2*Math.PI*58*(1-s/100);}));
  $id('scoreText').textContent=`Share of evaluated applications that are active or newly created (not stale) within the last ${META.staleDays} days.`;
  const chip=$id('ratingChip');
  chip.textContent=label; chip.style.color=col; chip.style.border=`1px solid ${col}`;

  const segs=[['Active',META.active],['New (Grace Period)',META.grace],['Stale',META.stale],['No Sign-In Record',META.noRecord]].filter(x=>x[1]>0);
  $id('exposureBar').innerHTML=segs.map(x=>`<div class="exposure-seg" style="width:0%;background:${statusMeta(x[0]).col}" data-pct="${(x[1]/META.total)*100}"></div>`).join('');
  $id('exposureLegend').innerHTML=segs.map(x=>`<span><span class="exposure-dot" style="background:${statusMeta(x[0]).col}"></span>${x[0]}: ${x[1]}</span>`).join('');

  const stats=[
    ['📦',META.total,'Apps Evaluated','c-trust'],['✅',META.active,'Active','c-good'],
    ['🕸',META.stale,'Stale','c-risk'],['❔',META.noRecord,'No Sign-In Record','c-warn'],
    ['🆕',META.grace,'New (Grace Period)','c-info'],['🚫',META.excludedMicrosoft,'Microsoft Apps Excluded','c-purple'],
    ['⛔',META.excludedDisabled,'Disabled Apps Excluded','c-purple'],['⏱',META.executionTime,'Execution Time','c-trust']
  ];
  $id('overviewStats').innerHTML=stats.map(x=>`<div class="stat-card ${x[3]}"><div class="stat-icon">${x[0]}</div><div class="stat-value">${escH(x[1])}</div><div class="stat-label">${x[2]}</div></div>`).join('');

  $id('layerStack').innerHTML=TYPE_STATS.map((t,i)=>{
    const c=t.Pct>50?'var(--risk)':t.Pct>20?'var(--warn)':'var(--good)';
    return `<div class="layer-row" onclick="jumpToType(${i})">
      <div class="layer-weight">${t.Total}<br>apps</div>
      <div class="layer-label" title="${escH(t.Type)}">${escH(t.Type)}</div>
      <div class="layer-track"><div class="layer-fill" style="width:0%;background:${c}" data-pct="${t.Pct}"></div></div>
      <div class="layer-pct" style="color:${c}">${t.Pct}%</div></div>`;
  }).join('');

  const row=i=>{const a=APPS[i];return `<div class="list-row" onclick="openDetail(${i})">${dot(a)}<span class="lr-name">${escH(a.DisplayName)}</span><span class="td-meta">${daysText(a)}</span>${statusPill(a.Status)}</div>`;};
  const ids=APPS.map((a,i)=>i);
  const idle=ids.filter(i=>APPS[i].IsStale).sort((x,y)=>idleKey(APPS[y])-idleKey(APPS[x])).slice(0,8);
  const recent=ids.filter(i=>APPS[i].LastSignInUtc).sort((x,y)=>APPS[y].LastSignInUtc.localeCompare(APPS[x].LastSignInUtc)).slice(0,8);
  $id('idleList').innerHTML=idle.map(row).join('')||'<div class="empty">No stale applications.</div>';
  $id('recentList').innerHTML=recent.map(row).join('')||'<div class="empty">No sign-in activity recorded.</div>';

  const info=[['Tenant',META.tenant],['Scan Date',META.scanDate],['Scope',META.scope],
    ['Enabled / Disabled',META.enabled+' / '+META.disabled],['CSV',META.csvPath],['JSON',META.jsonPath],['HTML',META.htmlPath]];
  $id('sessionRows').innerHTML=info.filter(x=>x[1]).map(x=>`<div class="url-row"><span class="url-label">${x[0]}</span><span class="url-val">${escH(x[1])}</span></div>`).join('');
})();

function jumpToType(i){
  $id('typeFilter').value=TYPE_STATS[i].Type;
  $id('statusFilter').value='allstale';
  $id('enabledFilter').value=''; $id('tableSearch').value='';
  filterTable(); showPage('apps');
}

// ── All Apps table ──
let PAGE_SIZE=20, currentPage=1, sortCol='days', sortDir=-1, filtered=[];
const SORTS={
  name:a=>(a.DisplayName||'').toLowerCase(), type:a=>a.AppType, status:a=>a.Status,
  last:a=>a.LastSignInUtc||'', days:idleKey
};

function sortByCol(col){
  if(sortCol===col) sortDir=-sortDir; else{sortCol=col;sortDir=1;}
  filterTable();
}

function filterTable(){
  const q=$id('tableSearch').value.toLowerCase().trim();
  const st=$id('statusFilter').value, ty=$id('typeFilter').value, en=$id('enabledFilter').value;
  filtered=APPS.map((a,i)=>i).filter(i=>{
    const a=APPS[i];
    return (!q||[a.DisplayName,a.AppId,a.AppType,a.Publisher,a.Notes].join(' ').toLowerCase().includes(q))
      && (!st||(st==='allstale'?a.IsStale:a.Status===st))
      && (!ty||a.AppType===ty)
      && (!en||String(a.AccountEnabled)===en);
  });
  const key=SORTS[sortCol];
  filtered.sort((x,y)=>{const a=key(APPS[x]),b=key(APPS[y]);return (a>b?1:a<b?-1:0)*sortDir;});
  document.querySelectorAll('.apps-table thead th[data-col]').forEach(th=>{
    const on=th.dataset.col===sortCol;
    th.classList.toggle('sort-active',on);
    th.querySelector('.sort-arrow').textContent=on?(sortDir===1?'↑':'↓'):'↕';
  });
  currentPage=1; renderTable();
}

function renderTable(){
  const start=(currentPage-1)*PAGE_SIZE;
  $id('resultCount').textContent=`${filtered.length} of ${APPS.length}`;
  $id('pageInfo').textContent=filtered.length?`Showing ${start+1}–${Math.min(start+PAGE_SIZE,filtered.length)} of ${filtered.length}`:'No applications match the filters';
  $id('appsTableBody').innerHTML=filtered.slice(start,start+PAGE_SIZE).map((i,n)=>{
    const a=APPS[i];
    return `<tr onclick="openDetailFromList(${start+n})">
      <td class="td-name">${escH(a.DisplayName)}</td>
      <td><span class="auth-badge">${escH(a.AppType)}</span></td>
      <td>${statusPill(a.Status)}</td>
      <td class="td-meta">${escH(a.LastSignInUtc||'No record')}</td>
      <td class="td-meta">${daysText(a)}</td>
      <td class="td-meta">${escH(a.LastSignInSource||'–')}</td>
      <td class="td-meta">${enabledText(a)}</td></tr>`;
  }).join('');
  renderPagination();
}

function changePageSize(){PAGE_SIZE=parseInt($id('pageSizeSelect').value,10);currentPage=1;renderTable();}

function renderPagination(){
  const total=Math.ceil(filtered.length/PAGE_SIZE);
  if(total<=1){$id('pagination').innerHTML='';return;}
  let h=`<button class="page-btn" onclick="goPage(${currentPage-1})" ${currentPage===1?'disabled':''}>‹</button>`;
  for(let i=1;i<=total;i++){
    if(i===1||i===total||Math.abs(i-currentPage)<=1) h+=`<button class="page-btn ${i===currentPage?'active':''}" onclick="goPage(${i})">${i}</button>`;
    else if(Math.abs(i-currentPage)===2) h+='<span style="color:var(--muted);padding:0 4px">…</span>';
  }
  h+=`<button class="page-btn" onclick="goPage(${currentPage+1})" ${currentPage===total?'disabled':''}>›</button>`;
  $id('pagination').innerHTML=h;
}
function goPage(p){if(p<1||p>Math.ceil(filtered.length/PAGE_SIZE))return;currentPage=p;renderTable();}

TYPE_STATS.forEach(t=>{const o=document.createElement('option');o.value=t.Type;o.textContent=`${t.Type} (${t.Total})`;$id('typeFilter').appendChild(o);});
filterTable();

// ── Stale Findings ──
(function buildFindings(){
  const cols=['var(--warn)','var(--info)','var(--warn)','var(--warn)','var(--risk)','var(--risk)'];
  const html=[0,5,4,3,2,1].map(b=>{
    const ids=APPS.map((a,i)=>i).filter(i=>APPS[i].IsStale&&ageIndex(APPS[i])===b);
    if(!ids.length) return '';
    const title=b===0?'No sign-in record':'Idle: '+AGE_STATS[b].Label;
    return `<div class="finding-group" style="border-left:3px solid ${cols[b]}">
      <div class="finding-group-head">
        <div style="flex:1">
          <div class="finding-group-title">${escH(title)}</div>
          <div class="finding-group-desc">${AGE_STATS[b].Pct}% of stale candidates</div>
          <div class="affected-apps-toggle" onclick="toggleAffected(this)">▸ Show affected apps (${ids.length})</div>
          <div class="affected-apps-list">${ids.map(i=>`<span class="affected-app-chip" onclick="openDetail(${i})">${escH(APPS[i].DisplayName)}</span>`).join('')}</div>
        </div>
        <div class="finding-group-impact" style="color:${cols[b]}">${plural(ids.length)}</div>
      </div>
    </div>`;
  }).join('');
  $id('findingsContainer').innerHTML=html||'<div class="empty big">✅ No stale applications found.</div>';
})();

function toggleAffected(btn){
  const list=btn.nextElementSibling;
  const open=list.classList.toggle('open');
  btn.textContent=open?btn.textContent.replace('▸','▾').replace('Show','Hide'):btn.textContent.replace('▾','▸').replace('Hide','Show');
}

// ── Recommendations ──
$id('recommendationsContainer').innerHTML=RECOS.map((r,n)=>{
  const col=r.severity==='Critical'?'var(--risk)':'var(--warn)';
  return `<div class="reco-card pri-${r.severity==='Critical'?'Critical':'Medium'}">
    <div class="reco-rank"><span class="reco-sev-dot" style="background:${col}"></span>Item ${n+1} · ${r.severity}</div>
    <div class="reco-title">${escH(r.title)}</div>
    <div class="reco-desc">${escH(r.desc)}</div>
    <div class="reco-meta"><span class="reco-meta-chip">📦 ${plural(r.count)} affected</span></div>
    <button class="btn" onclick="showAffected(${n})">View affected apps ›</button>
  </div>`;
}).join('')||'<div class="empty big">🏆 No remediation actions are needed.</div>';

function showAffected(n){
  const f=RECOS[n].filter;
  $id('tableSearch').value=''; $id('enabledFilter').value='';
  $id('typeFilter').value=f==='proxy'?'App Proxy':f==='mi'?'Managed Identity':'';
  $id('statusFilter').value=f==='norecord'?'No Sign-In Record':'allstale';
  filterTable(); showPage('apps');
}

// ── Explorer ──
let explorerGroup='AppType';
function setExplorerGroup(btn){
  document.querySelectorAll('.explorer-tab').forEach(b=>b.classList.toggle('active',b===btn));
  explorerGroup=btn.dataset.group; buildExplorer();
}
function groupBy(field){
  const map=new Map();
  APPS.forEach((a,i)=>{const k=a[field]||'None';if(!map.has(k))map.set(k,[]);map.get(k).push(i);});
  return [...map.entries()].sort((a,b)=>b[1].length-a[1].length);
}
function buildExplorer(){
  $id('facetGrid').innerHTML=groupBy(explorerGroup).map(([label,ids])=>{
    const stale=ids.filter(i=>APPS[i].IsStale).length;
    ids.sort((x,y)=>idleKey(APPS[y])-idleKey(APPS[x]));
    return `<div class="facet-card">
      <div class="facet-card-head"><span class="fname">${escH(label)}</span><span class="fcount">${plural(ids.length)} · ${stale} stale</span></div>
      <div class="facet-apps">${ids.map(i=>`<div class="facet-app-row" onclick="openDetail(${i})">${dot(APPS[i])}<span class="facet-app-name" title="${escH(APPS[i].DisplayName)}">${escH(APPS[i].DisplayName)}</span><span class="td-meta">${daysText(APPS[i])}</span></div>`).join('')}</div>
    </div>`;
  }).join('');
}
buildExplorer();

// ── Analytics ──
function bars(id,items){
  const max=Math.max(1,...items.map(x=>x[1]));
  $id(id).innerHTML=items.map((x,i)=>`<div class="coverage-row"><span class="coverage-label" title="${escH(x[0])}">${escH(x[0])}</span><div class="coverage-bar"><div class="coverage-fill" style="width:0%;background:${x[2]||PALETTE[i%PALETTE.length]}" data-pct="${(x[1]/max)*100}"></div></div><span class="coverage-pct">${x[1]}</span></div>`).join('');
}
bars('statusBreakdown',Object.keys(STATUS).map(k=>[k,APPS.filter(a=>a.Status===k).length,STATUS[k].col]));
bars('ageBreakdown',AGE_STATS.map(b=>[b.Label,b.Count,'var(--warn)']));
bars('publisherBreakdown',groupBy('Publisher').map(([k,v])=>[k,v.length]));
bars('sourceBreakdown',groupBy('LastSignInSource').map(([k,v])=>[k,v.length]));

(function buildCallouts(){
  const enabledStale=APPS.filter(a=>a.IsStale&&a.AccountEnabled===true).length;
  const failed=APPS.filter(a=>a.LogsCheck==='Query failed').length;
  const c=[];
  c.push(['risk',`<strong>${plural(enabledStale)} stale and still enabled.</strong> Confirm ownership before disabling.`]);
  c.push(['warn','<strong>"No Sign-In Record" is not proof of non-use.</strong> It means no record was found in the activity report.']);
  if(META.detailed){
    c.push(['good',`<strong>Sign-in logs were checked.</strong> ${META.reconciled} stale candidate(s) were re-classified as Active. Logs cover 30 days at most.`]);
    if(failed) c.push(['risk',`<strong>${failed} log lookup(s) failed.</strong> Those apps keep their activity report status.`]);
  }else{
    c.push(['','<strong>Sign-in logs were not checked in this run.</strong> Use -DetailedSignInTypes to cross-check stale candidates.']);
  }
  $id('callouts').innerHTML=c.map(x=>`<div class="callout ${x[0]}">${x[1]}</div>`).join('');
})();

// ── Raw Data ──
const RAW_COLUMNS=APPS.length?Object.keys(APPS[0]):[];
let rawRows=[];
function renderRawTable(){
  const q=$id('rawSearch').value.toLowerCase().trim();
  rawRows=APPS.map(a=>RAW_COLUMNS.map(c=>a[c]==null?'':String(a[c]))).filter(r=>!q||r.some(v=>v.toLowerCase().includes(q)));
  $id('rawResultCount').textContent=`${rawRows.length} of ${APPS.length}`;
  $id('rawTable').innerHTML='<thead><tr>'+RAW_COLUMNS.map(c=>`<th>${escH(c)}</th>`).join('')+'</tr></thead><tbody>'
    +rawRows.map(r=>'<tr>'+r.map(v=>`<td>${escH(v)}</td>`).join('')+'</tr>').join('')+'</tbody>';
}
renderRawTable();

// ── Detail drawer ──
let detailList=[], detailIndex=-1;
function openDetail(i){detailList=APPS.map((a,n)=>n);detailIndex=i;renderDetail();}
function openDetailFromList(n){detailList=filtered.slice();detailIndex=n;renderDetail();}
function navigateDetail(d){const n=detailIndex+d;if(n<0||n>=detailList.length)return;detailIndex=n;renderDetail();}

function renderDetail(){
  const a=APPS[detailList[detailIndex]];
  if(!a) return;
  $id('detailPrevBtn').disabled=detailIndex<=0;
  $id('detailNextBtn').disabled=detailIndex>=detailList.length-1;
  const col=statusMeta(a.Status).col;
  const rows=list=>list.map(x=>`<div class="url-row"><span class="url-label wide">${x[0]}</span><span class="url-val">${escH(x[1])}</span></div>`).join('');
  const noLog=a.LogsCheck==='Not run'?'Not checked':a.LogsCheck==='Query failed'?'Could not be confirmed':'No event in log window';
  $id('detailContent').innerHTML=`
    <div class="detail-app-header">
      <div class="detail-score-wrap days-ring" style="border-color:${col};color:${col}">${a.DaysSinceLastSignIn==null?'–':a.DaysSinceLastSignIn}<small>days idle</small></div>
      <div>
        <div class="detail-app-name">${escH(a.DisplayName)}</div>
        <div class="detail-app-id">App ID: ${escH(a.AppId)}</div>
        <div class="detail-app-id">Object ID: ${escH(a.ObjectId)}</div>
      </div>
    </div>
    <div class="detail-meta-row">
      ${statusPill(a.Status)}
      <span class="detail-chip">${escH(a.AppType)}</span>
      <span class="detail-chip">${enabledText(a)}</span>
      <span class="detail-chip">Publisher: ${escH(a.Publisher)}</span>
    </div>
    <div class="detail-section"><div class="detail-section-title">Activity Report (UTC)</div>${rows([
      ['Last sign-in',a.LastSignInUtc||'No record'],
      ['Delegated (client)',a.LastDelegatedClientUtc||'No record'],
      ['Delegated (resource)',a.LastDelegatedResourceUtc||'No record'],
      ['App-only (client)',a.LastAppOnlyClientUtc||'No record'],
      ['App-only (resource)',a.LastAppOnlyResourceUtc||'No record']])}</div>
    <div class="detail-section"><div class="detail-section-title">Sign-In Logs (UTC)</div>${rows([
      ['Interactive user',a.LastInteractiveUserUtc||noLog],
      ['Non-interactive user',a.LastNonInteractiveUserUtc||noLog],
      ['Service principal',a.LastServicePrincipalUtc||noLog],
      ['Managed identity',a.LastManagedIdentityUtc||noLog],
      ['Logs check',a.LogsCheck]])}</div>
    <div class="detail-section"><div class="detail-section-title">Properties</div>${rows([
      ['Created',a.CreatedUtc||'Could not be confirmed'],
      ['Notes',a.Notes||'Not set'],
      ['Principal type',a.ServicePrincipalType||'Could not be confirmed'],
      ['Identity kind',a.ManagedIdentityKind||'Not applicable'],
      ['Activity source',a.LastSignInSource||'None'],
      ['Status source',a.StatusSource]])}</div>`;
  $id('detailPanel').classList.add('open');
  document.body.style.overflow='hidden';
}
function closeDetail(){$id('detailPanel').classList.remove('open');document.body.style.overflow='';}
function copyDetail(field){
  const a=APPS[detailList[detailIndex]];
  if(!a) return;
  try{navigator.clipboard.writeText(String(a[field]||'')).then(()=>showToast('Copied to clipboard!'),()=>showToast('Copy not available','⚠'));}
  catch(e){showToast('Copy not available','⚠');}
}

// ── Exports ──
function csvCell(v){
  let s=v==null?'':String(v);
  if(/^[=+\-@\t\r]/.test(s)) s="'"+s;   // stop spreadsheet formula injection
  return '"'+s.replace(/"/g,'""')+'"';
}
function dlFile(content,name,type){
  const u=URL.createObjectURL(new Blob([content],{type}));
  const a=document.createElement('a');
  a.href=u; a.download=name; a.click();
  setTimeout(()=>URL.revokeObjectURL(u),1000);
}
function toCsv(header,rows){return [header,...rows].map(r=>r.map(csvCell).join(',')).join('\r\n');}
function selected(onlyFiltered){return onlyFiltered?filtered.map(i=>APPS[i]):APPS;}
function exportCSV(onlyFiltered){
  const data=selected(onlyFiltered);
  dlFile(toCsv(RAW_COLUMNS,data.map(a=>RAW_COLUMNS.map(c=>a[c]))),'StaleEntraApps.csv','text/csv');
  showToast(`Exported ${data.length} apps as CSV`);
}
function exportJSON(onlyFiltered){
  const data=selected(onlyFiltered);
  dlFile(JSON.stringify(data,null,2),'StaleEntraApps.json','application/json');
  showToast(`Exported ${data.length} apps as JSON`);
}
function exportRawCSV(){
  dlFile(toCsv(RAW_COLUMNS,rawRows),'StaleEntraAppsRaw.csv','text/csv');
  showToast(`Exported ${rawRows.length} rows as CSV`);
}
function exportRecommendationsCSV(){
  if(!RECOS.length){showToast('No recommendations to export','ℹ');return;}
  dlFile(toCsv(['Item','Severity','Title','Description','AffectedApps'],RECOS.map((r,i)=>[i+1,r.severity,r.title,r.desc,r.count])),'StaleAppRecommendations.csv','text/csv');
  showToast('Recommendations plan exported');
}

document.addEventListener('keydown',e=>{
  if(e.key==='Escape'){closeDetail();return;}
  const tag=document.activeElement.tagName;
  if(e.key==='/'&&tag!=='INPUT'&&tag!=='SELECT'){
    const inp=document.querySelector('.page.active input[type=text]');
    if(inp){e.preventDefault();inp.focus();}
  }
  if($id('detailPanel').classList.contains('open')){
    if(e.key==='ArrowLeft') navigateDetail(-1);
    if(e.key==='ArrowRight') navigateDetail(1);
  }
});

animateBars();
</script>
</body>
</html>
'@

    # Literal .Replace() is used (not -replace) so '$' in a name is never treated as
    # a regex substitution. App data goes in last so it is never re-scanned.
    $html = $html.Replace('__TENANT__', (ConvertTo-HtmlSafeText $SessionInfo.Tenant))
    $html = $html.Replace('__APPCOUNT__', "$($Summary.Total)")
    $html = $html.Replace('__STALECOUNT__', "$($Summary.StaleTotal)")
    $html = $html.Replace('__GENERATEDAT__', (ConvertTo-HtmlSafeText (Get-Date -Format "MMMM dd, yyyy 'at' hh:mm:ss tt")))
    $html = $html.Replace('__META_JSON__', (& $toScriptJson @($meta)))
    $html = $html.Replace('__RECOS_JSON__', (& $toScriptJson $recos))
    $html = $html.Replace('__TYPE_JSON__', (& $toScriptJson $Summary.ByType))
    $html = $html.Replace('__AGE_JSON__', (& $toScriptJson $Summary.AgeBuckets))
    $html = $html.Replace('__APPS_JSON__', (& $toScriptJson $Records))
    return $html
}

# ─────────────────────────────────────────────────────────────────────────────
# Main Function
# ─────────────────────────────────────────────────────────────────────────────

Function Get-StaleEntraApplications {
    [CmdletBinding(DefaultParameterSetName = 'DirectToken')]
    param(
        # Direct Token
        [Parameter(Mandatory = $true, ParameterSetName = 'DirectToken')]
        [ValidateNotNullOrEmpty()]
        [string]$AccessToken,

        # Client Credentials
        [Parameter(Mandatory = $true, ParameterSetName = 'ClientCredentials')]
        [ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')]
        [string]$ClientId,

        [Parameter(Mandatory = $true, ParameterSetName = 'ClientCredentials')]
        [System.Security.SecureString]$ClientSecret,

        [Parameter(Mandatory = $true, ParameterSetName = 'ClientCredentials')]
        [ValidatePattern('^[A-Za-z0-9\.\-]+$')]
        [string]$TenantId,

        # Common parameters
        [ValidateRange(1, 730)]
        [int]$StaleDays = 30,

        [ValidateSet('None', 'CSV', 'JSON', 'Both', IgnoreCase = $true)]
        [string]$exportFormat = 'None',

        [ValidateScript({
                if ([string]::IsNullOrEmpty($_) -or (($_ -notmatch '\.\.') -and ($_.IndexOfAny([System.IO.Path]::GetInvalidPathChars()) -lt 0))) {
                    $true
                }
                else {
                    throw "exportPath contains invalid characters or path traversal sequences (..)."
                }
            })]
        [string]$exportPath = '',

        [ValidateSet('StaleOnly', 'All')]
        [string]$DetailedScope = 'StaleOnly',

        [ValidateRange(1, 20)]
        [int]$ThrottleLimit = 5,

        [switch]$DetailedSignInTypes,

        [switch]$IncludeMicrosoftApps,

        [switch]$IncludeDisabled,

        [switch]$DisableParallel,

        [switch]$PassThru,

        # Help
        [Parameter(Mandatory = $true, ParameterSetName = 'Help')]
        [switch]$ShowHelp
    )

    # If ShowHelp, display friendly guide and exit
    if ($ShowHelp) {
        Show-FriendlyHelp
        return
    }

    # Publisher tenants that own Microsoft first-party service principals.
    # These are Microsoft's own tenants, not your tenant.
    $microsoftTenantIds = @(
        'f8cdef31-a31e-4b4a-93e4-5f571e91255a',
        '72f988bf-86f1-41af-91ab-2d7cd011db47'
    )

    # ─── Authentication ────────────────────────────────────────────────
    $effectiveToken = $null
    $usingClientCredentials = $false
    Try {
        if ($PSCmdlet.ParameterSetName -eq 'ClientCredentials') {
            Write-Host "  ⏳ Requesting access token via client credentials..." -ForegroundColor Yellow
            $effectiveToken = Connect-EntraID -ClientId $ClientId -ClientSecret $ClientSecret -TenantId $TenantId -RefreshInterval 20
            if (-not $effectiveToken) {
                Write-Error "Failed to obtain access token. Please check your credentials."
                return
            }
            Write-Host "  ✅ Authentication successful" -ForegroundColor Green
            $usingClientCredentials = $true
        }
        else {
            $effectiveToken = $AccessToken
        }
    }
    Catch {
        Write-Error "Authentication failed: $($_.Exception.Message)"
        return
    }

    # ─── Start scan ───────────────────────────────────────────────────
    $startTime = Get-Date
    $nowUtc = $startTime.ToUniversalTime()
    $cutoffUtc = $nowUtc.AddDays(-$StaleDays)
    $currentDateTime = Get-Date -Format "yyyyMMdd-HHmmss"
    Write-Banner

    if ($exportFormat -ne 'None' -and -not $exportPath) {
        $exportPath = "C:\Temp\StaleEntraApps_$currentDateTime"
    }

    $homeTenantId = Get-TenantIdFromToken -Token $effectiveToken
    $tenantInfo = Get-TenantDetails -AccessToken $effectiveToken
    if (-not $homeTenantId -and $tenantInfo) { $homeTenantId = $tenantInfo.TenantId }
    if (-not $homeTenantId) {
        Write-Warning "Tenant ID could not be confirmed from the token. App type detection for external (SaaS) apps will rely on template and SSO settings only."
    }

    $tenantLabel = if ($tenantInfo -and $tenantInfo.TenantName) { "$($tenantInfo.TenantName) ($homeTenantId)" }
    elseif ($homeTenantId) { "$homeTenantId" }
    else { "Could not be confirmed" }

    $scopeLabel = "Non-Microsoft apps"
    if ($IncludeMicrosoftApps) { $scopeLabel = "All apps incl. Microsoft" }
    if ($IncludeDisabled) { $scopeLabel += ", incl. disabled" } else { $scopeLabel += ", enabled only" }

    $sessionInfo = @{
        Tenant   = $tenantLabel
        ScanDate = Get-Date -Format "MMM dd, yyyy"
        Scope    = $scopeLabel
    }

    $psVersion = $PSVersionTable.PSVersion.Major
    $logWindowDays = [math]::Min($StaleDays, 30)

    if ($ThrottleLimit -gt 10 -and -not $DisableParallel -and $DetailedSignInTypes) {
        Write-Host ""
        Write-Host "  ⚠ WARNING: ThrottleLimit > 10 may cause API throttling on the sign-in logs!" -ForegroundColor Yellow
        Write-Host "  Recommended: Use ThrottleLimit 3-5, or -DisableParallel for the most predictable run" -ForegroundColor Yellow
        Write-Host ""
        Start-Sleep -Seconds 2
    }

    Write-Section -Title "Configuration" -Data @{
        "Stale Threshold" = "$StaleDays days (cutoff $($cutoffUtc.ToString('yyyy-MM-dd')) UTC)"
        "Scope"           = $scopeLabel
        "Detailed Logs"   = if ($DetailedSignInTypes) { "Enabled ($DetailedScope, last $logWindowDays days)" } else { "Disabled" }
        "Export Format"   = $exportFormat
        "Export Path"     = if ($exportPath) { $exportPath } else { "Not specified" }
        "Parallel Mode"   = if ($DetailedSignInTypes -and -not $DisableParallel) { "Auto for log lookups ($ThrottleLimit threads, PS7+, 50+ apps)" } else { "Disabled" }
        "PowerShell Ver"  = "$($PSVersionTable.PSVersion.Major).$($PSVersionTable.PSVersion.Minor)"
        "Auth Method"     = if ($usingClientCredentials) { "Client Credentials" } else { "Direct Token" }
    }

    $headers = @{ "Authorization" = "Bearer $effectiveToken" }
    $stage = 0

    # ─── STAGE 1: Discover service principals ─────────────────────────
    $stage++
    Write-StageHeader -StageNumber $stage -StageTitle "Discovering Applications" -Description "Fetching service principals from Entra ID using Microsoft Graph API"

    $spSelect = 'id,appId,displayName,servicePrincipalType,accountEnabled,appOwnerOrganizationId,createdDateTime,tags,alternativeNames,preferredSingleSignOnMode,applicationTemplateId,notes'
    $spUri = 'https://graph.microsoft.com/beta/servicePrincipals?$top=999&$select=' + $spSelect

    Write-Host "  " -NoNewline
    Write-Host "⟳ " -NoNewline -ForegroundColor Cyan
    Write-Host "Connecting to Microsoft Graph API..." -ForegroundColor Gray

    $allSps = $null
    Try {
        $allSps = Get-GraphPagedResults -Uri $spUri -Headers $headers -RenewToken:$usingClientCredentials
    }
    Catch {
        Write-Host "  ✗ Error retrieving service principals: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "    Check that Application.Read.All is granted and admin-consented." -ForegroundColor Yellow
        return
    }

    $inScope = New-Object 'System.Collections.Generic.List[object]'
    $excludedMicrosoft = 0
    $excludedDisabled = 0
    foreach ($sp in $allSps) {
        $owner = "$($sp.appOwnerOrganizationId)"
        if (-not $IncludeMicrosoftApps -and ($microsoftTenantIds -contains $owner)) {
            $excludedMicrosoft++
            continue
        }
        if (-not $IncludeDisabled -and $sp.accountEnabled -eq $false) {
            $excludedDisabled++
            continue
        }
        $inScope.Add($sp)
    }

    Write-Host "  " -NoNewline
    Write-Host "✓ " -NoNewline -ForegroundColor Green
    Write-Host "Retrieved $($allSps.Count) service principals: $($inScope.Count) in scope, $excludedMicrosoft Microsoft and $excludedDisabled disabled excluded" -ForegroundColor Green

    # ─── STAGE 2: Sign-in activity report ─────────────────────────────
    $stage++
    Write-StageHeader -StageNumber $stage -StageTitle "Retrieving Sign-In Activity" -Description "Reading the service principal sign-in activity report"

    $activityMap = @{}
    Try {
        $activityItems = Get-GraphPagedResults -Uri 'https://graph.microsoft.com/beta/reports/servicePrincipalSignInActivities' -Headers $headers -RenewToken:$usingClientCredentials
        foreach ($a in $activityItems) {
            if ($a.appId) { $activityMap["$($a.appId)".ToLowerInvariant()] = $a }
        }
    }
    Catch {
        Write-Host "  ✗ Error retrieving the sign-in activity report: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "    Check that AuditLog.Read.All is granted and admin-consented, and that the tenant has Entra ID P1/P2." -ForegroundColor Yellow
        return
    }

    Write-Host "  " -NoNewline
    Write-Host "✓ " -NoNewline -ForegroundColor Green
    Write-Host "Retrieved activity records for $($activityMap.Count) applications" -ForegroundColor Green

    # ─── STAGE 3: Evaluate applications ───────────────────────────────
    $stage++
    Write-StageHeader -StageNumber $stage -StageTitle "Evaluating Applications" -Description "Classifying each app and comparing its last sign-in with the $StaleDays-day threshold"

    $records = New-Object 'System.Collections.Generic.List[object]'
    $index = 0
    foreach ($sp in $inScope) {
        $index++
        $key = "$($sp.appId)".ToLowerInvariant()
        $activity = $null
        if ($activityMap.ContainsKey($key)) { $activity = $activityMap[$key] }
        $record = Get-StaleAppRecord -ServicePrincipal $sp -Activity $activity -Cutoff $cutoffUtc -Now $nowUtc -HomeTenantId $homeTenantId -MicrosoftTenantIds $microsoftTenantIds
        if ($record) { $records.Add($record) }
        if ($index % 200 -eq 0 -or $index -eq $inScope.Count) {
            Write-ProgressBar -Current $index -Total $inScope.Count -CurrentItem $sp.displayName
        }
    }

    Write-Host "`r" -NoNewline
    Write-Host (" " * 120) -NoNewline
    Write-Host "`r  " -NoNewline
    Write-Host "✓ " -NoNewline -ForegroundColor Green
    Write-Host "Evaluation complete: " -NoNewline -ForegroundColor Green
    Write-Host $records.Count -NoNewline -ForegroundColor White
    Write-Host " applications evaluated" -ForegroundColor Green

    # ─── STAGE 4 (optional): Sign-in logs per event type ──────────────
    if ($DetailedSignInTypes) {
        $stage++
        Write-StageHeader -StageNumber $stage -StageTitle "Checking Sign-In Logs by Type" -Description "Interactive, non-interactive, service principal and managed identity sign-ins (last $logWindowDays days)"

        if ($StaleDays -gt 30) {
            Write-Warning "Sign-in logs keep 30 days at most. The log window is capped at 30 days, so the logs can confirm recent activity but cannot confirm inactivity beyond 30 days."
        }

        $cutoffIso = $nowUtc.AddDays(-$logWindowDays).ToString("yyyy-MM-ddTHH:mm:ssZ")

        # Single source of truth for the lookup logic. Kept as text so the same
        # code runs in sequential mode and inside ForEach-Object -Parallel runspaces.
        $detailScriptText = @'
param([string]$AppId, [string]$Token, [string]$CutoffIso)

$result = [ordered]@{
    AppId              = $AppId
    InteractiveUser    = $null
    NonInteractiveUser = $null
    ServicePrincipal   = $null
    ManagedIdentity    = $null
    Failed             = $false
    Error              = ''
}

$guid = [guid]::Empty
if (-not [guid]::TryParse($AppId, [ref]$guid))
{
    $result.Failed = $true
    $result.Error = 'Invalid application ID'
    return [PSCustomObject]$result
}

$headers = @{ 'Authorization' = "Bearer $Token" }
$map = [ordered]@{
    interactiveUser    = 'InteractiveUser'
    nonInteractiveUser = 'NonInteractiveUser'
    servicePrincipal   = 'ServicePrincipal'
    managedIdentity    = 'ManagedIdentity'
}

foreach ($type in @($map.Keys))
{
    $filter = "appId eq '$($guid.ToString())' and createdDateTime ge $CutoffIso and signInEventTypes/any(t: t eq '$type')"
    $uri = 'https://graph.microsoft.com/beta/auditLogs/signIns?$top=5&$select=createdDateTime&$filter=' + [uri]::EscapeDataString($filter)
    $attempt = 0
    $done = $false
    while (-not $done)
    {
        $attempt++
        try
        {
            $resp = Invoke-RestMethod -Uri $uri -Headers $headers -Method Get -ErrorAction Stop
            $latest = $null
            foreach ($row in @($resp.value))
            {
                if ($row.createdDateTime)
                {
                    $d = ([datetime]$row.createdDateTime).ToUniversalTime()
                    if (-not $latest -or $d -gt $latest) { $latest = $d }
                }
            }
            $result[$map[$type]] = $latest
            $done = $true
        }
        catch
        {
            $code = 0
            if ($_.Exception.Response) { try { $code = [int]$_.Exception.Response.StatusCode } catch { } }
            if (($code -in 429, 502, 503, 504) -and $attempt -le 5)
            {
                $wait = 5
                try
                {
                    $h = $_.Exception.Response.Headers
                    $raw = $null
                    if ($h -is [System.Net.WebHeaderCollection]) { $raw = $h['Retry-After'] }
                    elseif ($h.RetryAfter -and $h.RetryAfter.Delta) { $raw = $h.RetryAfter.Delta.TotalSeconds }
                    $parsed = 0.0
                    if ($raw -and [double]::TryParse("$raw", [ref]$parsed) -and $parsed -gt 0) { $wait = [int][math]::Min([math]::Ceiling($parsed), 120) }
                }
                catch { }
                Start-Sleep -Seconds $wait
            }
            else
            {
                $result.Failed = $true
                $result.Error = "HTTP $code - $($_.Exception.Message)"
                $done = $true
            }
        }
    }
    if ($result.Failed) { break }
}

return [PSCustomObject]$result
'@

        if ($DetailedScope -eq 'All') { $targets = $records.ToArray() }
        else { $targets = @($records | Where-Object { $_.IsStale }) }

        $appIds = @($targets | Select-Object -ExpandProperty AppId)
        $useParallelDetail = (-not $DisableParallel) -and ($psVersion -ge 7) -and ($appIds.Count -ge 50)

        Write-Host "  " -NoNewline
        if ($useParallelDetail) {
            Write-Host "⚡ " -NoNewline -ForegroundColor Cyan
            Write-Host "Parallel mode for $($appIds.Count) applications ($ThrottleLimit threads)" -ForegroundColor Gray
        }
        else {
            Write-Host "⟳ " -NoNewline -ForegroundColor Cyan
            if ($psVersion -lt 7 -and -not $DisableParallel) { Write-Host "Sequential mode for $($appIds.Count) applications (PowerShell 7+ required for parallel)" -ForegroundColor Gray }
            else { Write-Host "Sequential mode for $($appIds.Count) applications" -ForegroundColor Gray }
        }
        Write-Host ""

        $detailMap = @{}
        $processed = 0

        if ($appIds.Count -gt 0) {
            if ($useParallelDetail) {
                $batchSize = 100                                          # NEW: work in chunks of 100 apps
                for ($offset = 0; $offset -lt $appIds.Count; $offset += $batchSize) {   # NEW: loop over the chunks
                    if ($usingClientCredentials) {                        # MOVED inside the loop
                        RenewTokenIfNeeded                                #   = fresh pass before EVERY chunk
                        $effectiveToken = $global:accessToken
                    }
                    $last  = [math]::Min($offset + $batchSize, $appIds.Count) - 1   # NEW: last item of this chunk
                    $batch = $appIds[$offset..$last]                                # NEW: pick this chunk's apps

                    $batch | ForEach-Object -Parallel {                   # CHANGED: was $appIds, now $batch
                        $worker = [scriptblock]::Create($using:detailScriptText)
                        & $worker $_ $using:effectiveToken $using:cutoffIso
                    } -ThrottleLimit $ThrottleLimit | ForEach-Object {
                        $processed++
                        $detailMap["$($_.AppId)".ToLowerInvariant()] = $_
                        if ($processed % 10 -eq 0 -or $processed -eq $appIds.Count) {
                            Write-ProgressBar -Current $processed -Total $appIds.Count -CurrentItem "Checking sign-in logs..."
                        }
                    }
                }                                                         # NEW: closes the chunk loop
            }
            else {
                $worker = [scriptblock]::Create($detailScriptText)
                foreach ($id in $appIds) {
                    $processed++
                    if ($usingClientCredentials) {
                        RenewTokenIfNeeded
                        $effectiveToken = $global:accessToken
                    }
                    $detailResult = & $worker $id $effectiveToken $cutoffIso
                    $detailMap["$id".ToLowerInvariant()] = $detailResult
                    if ($processed % 5 -eq 0 -or $processed -eq $appIds.Count) {
                        Write-ProgressBar -Current $processed -Total $appIds.Count -CurrentItem $id
                    }
                }
            }
        }

        # Merge the log results into the records and reconcile stale candidates
        $failedLookups = 0
        $firstError = ''
        $fmt = 'yyyy-MM-dd HH:mm:ss'
        foreach ($r in $records) {
            $key = "$($r.AppId)".ToLowerInvariant()
            if (-not $detailMap.ContainsKey($key)) { continue }
            $d = $detailMap[$key]

            if ($d.Failed) {
                $failedLookups++
                if (-not $firstError) { $firstError = $d.Error }
                $r.LogsCheck = 'Query failed'
                continue
            }

            if ($d.InteractiveUser) { $r.LastInteractiveUserUtc = $d.InteractiveUser.ToString($fmt) }
            if ($d.NonInteractiveUser) { $r.LastNonInteractiveUserUtc = $d.NonInteractiveUser.ToString($fmt) }
            if ($d.ServicePrincipal) { $r.LastServicePrincipalUtc = $d.ServicePrincipal.ToString($fmt) }
            if ($d.ManagedIdentity) { $r.LastManagedIdentityUtc = $d.ManagedIdentity.ToString($fmt) }

            $logDates = @($d.InteractiveUser, $d.NonInteractiveUser, $d.ServicePrincipal, $d.ManagedIdentity | Where-Object { $_ })
            if ($logDates.Count -eq 0) {
                $r.LogsCheck = 'No events in window'
                continue
            }

            $latestLog = $logDates | Sort-Object -Descending | Select-Object -First 1
            $currentLast = ConvertTo-UtcDateTime $r.LastSignInUtc
            if (-not $currentLast -or $latestLog -gt $currentLast) {
                $r.LastSignInUtc = $latestLog.ToString($fmt)
                $r.LastSignInSource = 'Sign-in logs'
                $r.DaysSinceLastSignIn = [int][math]::Floor(($nowUtc - $latestLog).TotalDays)
            }

            if ($r.IsStale) {
                $r.Status = 'Active'
                $r.IsStale = $false
                $r.StatusSource = 'Sign-in logs (reconciled)'
                $r.LogsCheck = 'Sign-in events found'
            }
            else {
                $r.LogsCheck = 'Retrieved'
            }
        }

        Write-Host "`r" -NoNewline
        Write-Host (" " * 120) -NoNewline
        Write-Host "`r  " -NoNewline
        Write-Host "✓ " -NoNewline -ForegroundColor Green
        Write-Host "Sign-in log check complete: $processed applications checked" -ForegroundColor Green
        if ($failedLookups -gt 0) {
            Write-Warning "$failedLookups lookups failed (first error: $firstError). Check AuditLog.Read.All, Directory.Read.All and the Entra ID P1/P2 licence. Those apps keep their activity report status."
        }
    }

    # ─── STAGE: Hygiene score ─────────────────────────────────────────
    $stage++
    Write-StageHeader -StageNumber $stage -StageTitle "Calculating Hygiene Score" -Description "Summarising stale applications by type and age"

    $summary = Get-StaleSummary -Records $records.ToArray()

    Write-Host "  " -NoNewline
    Write-Host "✓ " -NoNewline -ForegroundColor Green
    Write-Host "Analysis completed" -ForegroundColor Green
    if ($summary.Reconciled -gt 0) {
        Write-Host "  ℹ $($summary.Reconciled) stale candidates were re-classified as Active based on sign-in log events" -ForegroundColor Cyan
    }

    Show-StaleInsights -Summary $summary -StaleDays $StaleDays

    $endTime = Get-Date
    $duration = $endTime - $startTime
    $durationFormatted = "{0:hh\:mm\:ss}" -f $duration

    $scanSummary = @{
        ExcludedMicrosoft = $excludedMicrosoft
        ExcludedDisabled  = $excludedDisabled
        ExecutionTime     = $durationFormatted
    }

    # ─── STAGE: Generate reports ──────────────────────────────────────
    $stage++
    Write-StageHeader -StageNumber $stage -StageTitle "Generating Reports" -Description "Creating export files and HTML report"

    $csvPath = $null; $jsonPath = $null; $htmlPath = $null

    if ($records.Count -gt 0) {
        Try {
            $targetBase = if ($exportPath) { $exportPath } else { "C:\Temp\StaleEntraApps_$currentDateTime" }
            if ($targetBase -match '[\\/]$' -or (Test-Path -Path $targetBase -PathType Container)) {
                $targetBase = Join-Path -Path $targetBase -ChildPath "StaleEntraApps_$currentDateTime"
            }
            $targetDir = Split-Path -Path $targetBase -Parent
            if ($targetDir -and -not (Test-Path -Path $targetDir)) {
                $null = New-Item -ItemType Directory -Path $targetDir -Force
            }

            if ($exportFormat -eq 'CSV' -or $exportFormat -eq 'Both') {
                Write-Host "  " -NoNewline
                Write-Host "⟳ " -NoNewline -ForegroundColor Cyan
                Write-Host "Exporting to CSV format..." -ForegroundColor Gray
                $csvPath = "$targetBase.csv"
                $records | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8
                Write-Host "  " -NoNewline
                Write-Host "✓ " -NoNewline -ForegroundColor Green
                Write-Host "CSV exported: " -NoNewline -ForegroundColor Gray
                Write-Host $csvPath -ForegroundColor White
            }
            if ($exportFormat -eq 'JSON' -or $exportFormat -eq 'Both') {
                Write-Host "  " -NoNewline
                Write-Host "⟳ " -NoNewline -ForegroundColor Cyan
                Write-Host "Exporting to JSON format..." -ForegroundColor Gray
                $jsonPath = "$targetBase.json"
                $records | ConvertTo-Json -Depth 3 | Set-Content -Path $jsonPath -Encoding UTF8
                Write-Host "  " -NoNewline
                Write-Host "✓ " -NoNewline -ForegroundColor Green
                Write-Host "JSON exported: " -NoNewline -ForegroundColor Gray
                Write-Host $jsonPath -ForegroundColor White
            }

            Write-Host "  " -NoNewline
            Write-Host "⟳ " -NoNewline -ForegroundColor Cyan
            Write-Host "Generating HTML report with insights..." -ForegroundColor Gray

            $htmlPath = "$targetBase.html"
            $htmlContent = Generate-HtmlReport -SessionInfo $sessionInfo -ScanSummary $scanSummary -Records $records.ToArray() -Summary $summary -StaleDays $StaleDays -DetailedRun ([bool]$DetailedSignInTypes) -CsvPath $csvPath -JsonPath $jsonPath -HtmlPath $htmlPath
            $htmlContent | Out-File -FilePath $htmlPath -Encoding UTF8

            Write-Host "  " -NoNewline
            Write-Host "✓ " -NoNewline -ForegroundColor Green
            Write-Host "HTML report generated: " -NoNewline -ForegroundColor Gray
            Write-Host $htmlPath -ForegroundColor White
        }
        Catch {
            Write-Host "  " -NoNewline
            Write-Host "✗ " -NoNewline -ForegroundColor Red
            Write-Host "Report generation failed: $($_.Exception.Message)" -ForegroundColor Red
        }
    }
    else {
        Write-Warning "No applications were in scope, so no reports were generated."
    }

    # ─── Final Summary ───────────────────────────────────────────────
    Write-Host ""
    Write-Host ("-" * 80) -ForegroundColor Cyan
    Write-CenteredText "Scan Complete" -Color Green
    Write-Host ("-" * 80) -ForegroundColor Cyan

    Write-Section -Title "Execution Summary" -Data @{
        "Apps Evaluated"     = $summary.Total
        "Active"             = $summary.Active
        "Stale"              = $summary.Stale
        "No Sign-In Record"  = $summary.NoRecord
        "New (Grace Period)" = $summary.Grace
        "Hygiene Score"      = "$($summary.Score)/100"
        "Microsoft Excluded" = $excludedMicrosoft
        "Disabled Excluded"  = $excludedDisabled
        "Execution Time"     = $scanSummary.ExecutionTime
    }

    Write-Host ""
    Write-Host ("-" * 80) -ForegroundColor Cyan
    Write-Host ""

    if ($PassThru) {
        return $records.ToArray()
    }
}
