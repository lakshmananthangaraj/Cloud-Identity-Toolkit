<#

Author       : Lakshmanan Thangaraj
Version      : 1.0
Created-On   : 07 December 2026
Modified-On  : 07 December 2026

.SYNOPSIS
    Counts Entra enterprise applications by SSO type for reporting tables.

.DESCRIPTION
    Reads service principals from Microsoft Graph and returns counts for total
    enterprise apps, SAML SSO, OIDC/OAuth 2.0 (estimated) and gallery apps.
    Read-only. Optionally exports the per-app detail so the counts can be verified.

.PARAMETER ExcludeMicrosoftApps
    Excludes Microsoft first-party service principals from all counts.

.PARAMETER ExportPath
    Optional CSV path for per-app detail.

.INPUTS
    None

.OUTPUTS
    System.Management.Automation.PSCustomObject

.EXAMPLE
    Get-EntraEnterpriseAppSummary -ExcludeMicrosoftApps -ExportPath .\apps.csv

.NOTES
    ─────────────────────────────────────────────────────────────────────────────
    Version History:
    ─────────────────────────────────────────────────────────────────────────────
    1.0 (07-Dec-2026) - Initial release

    ─────────────────────────────────────────────────────────────────────────────
    Pre-Requisites:
    ─────────────────────────────────────────────────────────────────────────────
    1. Microsoft.Graph.Applications module
    2. Application.Read.All (delegated) permission

    ─────────────────────────────────────────────────────────────────────────────
    Known Limitations:
    ─────────────────────────────────────────────────────────────────────────────
    - OIDC/OAuth count is an estimate: non-SAML apps that have redirect URIs.
    It could not be confirmed per app from a single Graph property.

.LINK
    https://learn.microsoft.com/graph/api/serviceprincipal-list

#>


Function Get-EntraEnterpriseAppSummary
{
    [CmdletBinding()]
    param (
        [Parameter()]
        [switch]$ExcludeMicrosoftApps,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [ValidateScript({ $_ -notmatch '\.\.' })]
        [string]$ExportPath
    )

    Try
    {
        If (-not (Get-Command Get-MgServicePrincipal -ErrorAction SilentlyContinue))
        {
            Throw 'Get-MgServicePrincipal not found. Install Microsoft.Graph.Applications.'
        }
        If (-not (Get-MgContext))
        {
            Connect-MgGraph -Scopes 'Application.Read.All'
        }

        $msTenantId = 'f8cdef31-a31e-4b4a-93e4-5f571e91255a'
        $props = 'Id','DisplayName','AppId','ServicePrincipalType','PreferredSingleSignOnMode',
                 'Tags','ReplyUrls','AppOwnerOrganizationId'

        Write-Verbose 'Retrieving service principals...'
        $apps = Get-MgServicePrincipal -All -Property $props |
            Where-Object { $_.ServicePrincipalType -eq 'Application' }

        If ($ExcludeMicrosoftApps)
        {
            $apps = $apps | Where-Object { $_.AppOwnerOrganizationId -ne $msTenantId }
        }

        $detail = ForEach ($a in $apps)
        {
            $isSaml    = ($a.PreferredSingleSignOnMode -eq 'saml')
            $isGallery = ($a.Tags -contains 'WindowsAzureActiveDirectoryGalleryApplicationPrimaryV1') -or
                         ($a.Tags -contains 'WindowsAzureActiveDirectoryGalleryApplicationNonPrimaryV1')
            $isOidc    = (-not $isSaml) -and
                         ($a.PreferredSingleSignOnMode -notin 'password','oidc_placeholder') -and
                         (@($a.ReplyUrls).Count -gt 0)

            [PSCustomObject]@{
                DisplayName = $a.DisplayName
                AppId       = $a.AppId
                SsoMode     = $a.PreferredSingleSignOnMode
                IsSaml      = $isSaml
                IsOidcOAuth = $isOidc
                IsGallery   = $isGallery
            }
        }

        If ($ExportPath)
        {
            $detail | Export-Csv -Path $ExportPath -NoTypeInformation -Encoding UTF8
        }

        [PSCustomObject]@{
            TotalEnterpriseApps = @($detail).Count
            SamlSso             = @($detail | Where-Object { $_.IsSaml }).Count
            OidcOAuthEstimate   = @($detail | Where-Object { $_.IsOidcOAuth }).Count
            GalleryApps         = @($detail | Where-Object { $_.IsGallery }).Count
        }
    }
    Catch
    {
        Write-Warning "Failed to build summary: $($_.Exception.Message)"
    }
}
