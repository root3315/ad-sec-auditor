using System.DirectoryServices;
using System.DirectoryServices.AccountManagement;
using AdSecAuditor.Models;

namespace AdSecAuditor.Services;

/// <summary>
/// Core service for auditing Active Directory security configurations
/// </summary>
public class AdAuditorService
{
    private readonly AuditOptions _options;
    private readonly List<SecurityFinding> _findings = new();
    private int _findingCounter;

    public AdAuditorService(AuditOptions options)
    {
        _options = options;
    }

    public async Task<AuditResult> RunAuditAsync()
    {
        var result = new AuditResult
        {
            AuditStartTime = DateTime.UtcNow,
            DomainName = _options.TargetDomain
        };

        try
        {
            if (_options.CheckPasswordPolicy)
            {
                await AuditPasswordPolicyAsync();
            }

            if (_options.CheckAccountPolicy)
            {
                await AuditAccountPoliciesAsync();
            }

            if (_options.CheckKerberos)
            {
                await AuditKerberosConfigurationAsync();
            }

            if (_options.CheckGroupPolicy)
            {
                await AuditGroupPoliciesAsync();
            }

            if (_options.CheckLdapSecurity)
            {
                await AuditLdapSecurityAsync();
            }

            if (_options.CheckAuditPolicy)
            {
                await AuditAuditPoliciesAsync();
            }

            if (_options.CheckTrustRelationships)
            {
                await AuditTrustRelationshipsAsync();
            }

            if (_options.CheckServiceAccounts)
            {
                await AuditServiceAccountsAsync();
            }
        }
        catch (Exception ex)
        {
            AddFinding(
                "AUDIT_ERROR",
                "Audit Execution Error",
                $"An error occurred during audit: {ex.Message}",
                SeverityLevel.High,
                CheckCategory.AuditPolicy,
                "Review the error and ensure proper permissions",
                isCompliant: false
            );
        }

        result.AuditEndTime = DateTime.UtcNow;
        result.Findings = _findings;
        result.CalculateSummary();

        return result;
    }

    private void AddFinding(
        string id,
        string title,
        string description,
        SeverityLevel severity,
        CheckCategory category,
        string recommendation,
        string affectedObject = "",
        string currentValue = "",
        string expectedValue = "",
        bool isCompliant = true)
    {
        _findingCounter++;
        _findings.Add(new SecurityFinding
        {
            Id = $"{id}-{_findingCounter:D3}",
            Title = title,
            Description = description,
            Severity = severity,
            Category = category,
            Recommendation = recommendation,
            AffectedObject = affectedObject,
            CurrentValue = currentValue,
            ExpectedValue = expectedValue,
            IsCompliant = isCompliant
        });
    }

    private async Task AuditPasswordPolicyAsync()
    {
        await Task.Run(() =>
        {
            CheckMinimumPasswordLength();
            CheckPasswordComplexity();
            CheckPasswordHistorySize();
            CheckMaximumPasswordAge();
            CheckReversibleEncryption();
        });
    }

    private void CheckMinimumPasswordLength()
    {
        const int minimumRecommendedLength = 14;
        int currentLength = GetPasswordMinimumLength();

        AddFinding(
            "PWD-001",
            "Minimum Password Length",
            $"Current minimum password length is {currentLength} characters",
            currentLength >= minimumRecommendedLength ? SeverityLevel.Informational : SeverityLevel.High,
            CheckCategory.PasswordPolicy,
            "Set minimum password length to at least 14 characters via Group Policy",
            "Domain Password Policy",
            currentLength.ToString(),
            $"{minimumRecommendedLength}+ characters",
            currentLength >= minimumRecommendedLength
        );
    }

    private void CheckPasswordComplexity()
    {
        bool isEnabled = IsPasswordComplexityEnabled();

        AddFinding(
            "PWD-002",
            "Password Complexity Requirements",
            $"Password complexity is {(isEnabled ? "enabled" : "disabled")}",
            isEnabled ? SeverityLevel.Informational : SeverityLevel.Critical,
            CheckCategory.PasswordPolicy,
            "Enable password complexity requirements via Group Policy",
            "Domain Password Policy",
            isEnabled ? "Enabled" : "Disabled",
            "Enabled",
            isEnabled
        );
    }

    private void CheckPasswordHistorySize()
    {
        const int minimumHistorySize = 24;
        int historySize = GetPasswordHistorySize();

        AddFinding(
            "PWD-003",
            "Enforce Password History",
            $"Password history size is {historySize} passwords remembered",
            historySize >= minimumHistorySize ? SeverityLevel.Informational : SeverityLevel.Medium,
            CheckCategory.PasswordPolicy,
            "Configure password history to remember at least 24 passwords",
            "Domain Password Policy",
            historySize.ToString(),
            $"{minimumHistorySize}+ passwords",
            historySize >= minimumHistorySize
        );
    }

    private void CheckMaximumPasswordAge()
    {
        const int maximumRecommendedDays = 90;
        int maxPasswordAge = GetMaximumPasswordAgeDays();

        AddFinding(
            "PWD-004",
            "Maximum Password Age",
            $"Maximum password age is {maxPasswordAge} days",
            maxPasswordAge <= maximumRecommendedDays && maxPasswordAge > 0 
                ? SeverityLevel.Informational 
                : SeverityLevel.Medium,
            CheckCategory.PasswordPolicy,
            "Set maximum password age to 90 days or less (or use modern authentication)",
            "Domain Password Policy",
            maxPasswordAge > 0 ? $"{maxPasswordAge} days" : "Never expires",
            $"1-{maximumRecommendedDays} days",
            maxPasswordAge <= maximumRecommendedDays && maxPasswordAge > 0
        );
    }

    private void CheckReversibleEncryption()
    {
        bool isEnabled = IsReversibleEncryptionEnabled();

        AddFinding(
            "PWD-005",
            "Reversible Encryption Storage",
            $"Reversible encryption is {(isEnabled ? "enabled" : "disabled")}",
            !isEnabled ? SeverityLevel.Informational : SeverityLevel.Critical,
            CheckCategory.PasswordPolicy,
            "Disable reversible encryption storage unless absolutely required",
            "Domain Password Policy",
            isEnabled ? "Enabled" : "Disabled",
            "Disabled",
            !isEnabled
        );
    }

    private async Task AuditAccountPoliciesAsync()
    {
        await Task.Run(() =>
        {
            CheckAccountLockoutThreshold();
            CheckAccountLockoutDuration();
            CheckResetAccountLockoutCounter();
            CheckGuestAccountStatus();
            CheckAdministratorAccountName();
        });
    }

    private void CheckAccountLockoutThreshold()
    {
        const int recommendedThreshold = 5;
        int threshold = GetAccountLockoutThreshold();

        AddFinding(
            "ACC-001",
            "Account Lockout Threshold",
            $"Account lockout threshold is {threshold} invalid logon attempts",
            threshold <= recommendedThreshold && threshold > 0 
                ? SeverityLevel.Informational 
                : SeverityLevel.Medium,
            CheckCategory.AccountPolicy,
            "Set account lockout threshold to 5 or fewer invalid logon attempts",
            "Domain Account Policy",
            threshold > 0 ? threshold.ToString() : "Disabled",
            $"1-{recommendedThreshold} attempts",
            threshold <= recommendedThreshold && threshold > 0
        );
    }

    private void CheckAccountLockoutDuration()
    {
        const int minimumDuration = 30;
        int duration = GetAccountLockoutDurationMinutes();

        AddFinding(
            "ACC-002",
            "Account Lockout Duration",
            $"Account lockout duration is {duration} minutes",
            duration >= minimumDuration || duration == 0 
                ? SeverityLevel.Informational 
                : SeverityLevel.Medium,
            CheckCategory.AccountPolicy,
            "Set account lockout duration to at least 30 minutes",
            "Domain Account Policy",
            duration > 0 ? $"{duration} minutes" : "Until unlocked",
            $"{minimumDuration}+ minutes",
            duration >= minimumDuration || duration == 0
        );
    }

    private void CheckResetAccountLockoutCounter()
    {
        const int recommendedResetTime = 30;
        int resetTime = GetResetAccountLockoutCounterMinutes();

        AddFinding(
            "ACC-003",
            "Reset Account Lockout Counter",
            $"Lockout counter resets after {resetTime} minutes",
            resetTime >= recommendedResetTime 
                ? SeverityLevel.Informational 
                : SeverityLevel.Low,
            CheckCategory.AccountPolicy,
            "Configure reset time to at least 30 minutes",
            "Domain Account Policy",
            $"{resetTime} minutes",
            $"{recommendedResetTime}+ minutes",
            resetTime >= recommendedResetTime
        );
    }

    private void CheckGuestAccountStatus()
    {
        bool isEnabled = IsGuestAccountEnabled();

        AddFinding(
            "ACC-004",
            "Guest Account Status",
            $"Guest account is {(isEnabled ? "enabled" : "disabled")}",
            !isEnabled ? SeverityLevel.Informational : SeverityLevel.High,
            CheckCategory.AccountPolicy,
            "Disable the Guest account unless specifically required",
            "CN=Guest,CN=Users",
            isEnabled ? "Enabled" : "Disabled",
            "Disabled",
            !isEnabled
        );
    }

    private void CheckAdministratorAccountName()
    {
        string adminName = GetAdministratorAccountName();
        bool isDefaultName = adminName.Equals("Administrator", StringComparison.OrdinalIgnoreCase);

        AddFinding(
            "ACC-005",
            "Administrator Account Rename",
            $"Administrator account name is '{adminName}'",
            !isDefaultName ? SeverityLevel.Informational : SeverityLevel.Medium,
            CheckCategory.AccountPolicy,
            "Rename the default Administrator account to prevent targeted attacks",
            "CN=Administrator,CN=Users",
            adminName,
            "Non-default name",
            !isDefaultName
        );
    }

    private async Task AuditKerberosConfigurationAsync()
    {
        await Task.Run(() =>
        {
            CheckMaxTicketLifetime();
            CheckMaxRenewableLifetime();
            CheckMaxServiceTicketAge();
            CheckKerberosEncryptionTypes();
        });
    }

    private void CheckMaxTicketLifetime()
    {
        const int maxRecommendedHours = 10;
        int lifetimeHours = GetMaxTicketLifetimeHours();

        AddFinding(
            "KERB-001",
            "Maximum Ticket Lifetime",
            $"Maximum ticket lifetime is {lifetimeHours} hours",
            lifetimeHours <= maxRecommendedHours 
                ? SeverityLevel.Informational 
                : SeverityLevel.Medium,
            CheckCategory.Kerberos,
            "Set maximum ticket lifetime to 10 hours or less",
            "Domain Kerberos Policy",
            $"{lifetimeHours} hours",
            $"1-{maxRecommendedHours} hours",
            lifetimeHours <= maxRecommendedHours
        );
    }

    private void CheckMaxRenewableLifetime()
    {
        const int maxRecommendedDays = 7;
        int renewableDays = GetMaxRenewableLifetimeDays();

        AddFinding(
            "KERB-002",
            "Maximum Renewable Lifetime",
            $"Maximum renewable lifetime is {renewableDays} days",
            renewableDays <= maxRecommendedDays 
                ? SeverityLevel.Informational 
                : SeverityLevel.Low,
            CheckCategory.Kerberos,
            "Set maximum renewable lifetime to 7 days or less",
            "Domain Kerberos Policy",
            $"{renewableDays} days",
            $"1-{maxRecommendedDays} days",
            renewableDays <= maxRecommendedDays
        );
    }

    private void CheckMaxServiceTicketAge()
    {
        const int maxRecommendedDays = 1;
        int serviceTicketAge = GetMaxServiceTicketAgeDays();

        AddFinding(
            "KERB-003",
            "Maximum Service Ticket Age",
            $"Maximum service ticket age is {serviceTicketAge} days",
            serviceTicketAge <= maxRecommendedDays 
                ? SeverityLevel.Informational 
                : SeverityLevel.Medium,
            CheckCategory.Kerberos,
            "Set maximum service ticket age to 1 day or less",
            "Domain Kerberos Policy",
            $"{serviceTicketAge} days",
            $"1-{maxRecommendedDays} days",
            serviceTicketAge <= maxRecommendedDays
        );
    }

    private void CheckKerberosEncryptionTypes()
    {
        bool supportsWeakEncryption = HasWeakKerberosEncryption();

        AddFinding(
            "KERB-004",
            "Kerberos Encryption Types",
            $"Weak encryption types {(supportsWeakEncryption ? "are" : "are not")} supported",
            !supportsWeakEncryption ? SeverityLevel.Informational : SeverityLevel.High,
            CheckCategory.Kerberos,
            "Disable RC4 and DES encryption types, use AES-256",
            "Domain Kerberos Policy",
            supportsWeakEncryption ? "RC4/DES enabled" : "AES only",
            "AES-256 only",
            !supportsWeakEncryption
        );
    }

    private async Task AuditGroupPoliciesAsync()
    {
        await Task.Run(() =>
        {
            CheckDomainAdminsGroupMembership();
            CheckEnterpriseAdminsGroupMembership();
            CheckSchemaAdminsGroupMembership();
            CheckAdministratorsGroupMembership();
            CheckPrivilegedGroupNesting();
        });
    }

    private void CheckDomainAdminsGroupMembership()
    {
        int memberCount = GetDomainAdminsMemberCount();
        bool hasExcessiveMembers = memberCount > 5;

        AddFinding(
            "GRP-001",
            "Domain Admins Group Membership",
            $"Domain Admins group has {memberCount} members",
            !hasExcessiveMembers ? SeverityLevel.Informational : SeverityLevel.High,
            CheckCategory.GroupPolicy,
            "Limit Domain Admins membership to essential accounts only",
            "CN=Domain Admins,CN=Users",
            $"{memberCount} members",
            "5 or fewer members",
            !hasExcessiveMembers
        );
    }

    private void CheckEnterpriseAdminsGroupMembership()
    {
        int memberCount = GetEnterpriseAdminsMemberCount();
        bool hasExcessiveMembers = memberCount > 3;

        AddFinding(
            "GRP-002",
            "Enterprise Admins Group Membership",
            $"Enterprise Admins group has {memberCount} members",
            !hasExcessiveMembers ? SeverityLevel.Informational : SeverityLevel.Critical,
            CheckCategory.GroupPolicy,
            "Limit Enterprise Admins membership to forest-level administrators only",
            "CN=Enterprise Admins,CN=Users",
            $"{memberCount} members",
            "3 or fewer members",
            !hasExcessiveMembers
        );
    }

    private void CheckSchemaAdminsGroupMembership()
    {
        int memberCount = GetSchemaAdminsMemberCount();
        bool hasExcessiveMembers = memberCount > 2;

        AddFinding(
            "GRP-003",
            "Schema Admins Group Membership",
            $"Schema Admins group has {memberCount} members",
            !hasExcessiveMembers ? SeverityLevel.Informational : SeverityLevel.Critical,
            CheckCategory.GroupPolicy,
            "Limit Schema Admins membership to essential personnel only",
            "CN=Schema Admins,CN=Users",
            $"{memberCount} members",
            "2 or fewer members",
            !hasExcessiveMembers
        );
    }

    private void CheckAdministratorsGroupMembership()
    {
        int memberCount = GetAdministratorsGroupMemberCount();
        bool hasExcessiveMembers = memberCount > 10;

        AddFinding(
            "GRP-004",
            "Administrators Group Membership",
            $"Administrators group has {memberCount} members",
            !hasExcessiveMembers ? SeverityLevel.Informational : SeverityLevel.Medium,
            CheckCategory.GroupPolicy,
            "Review and limit local Administrators group membership",
            "CN=Administrators,CN=Builtin",
            $"{memberCount} members",
            "10 or fewer members",
            !hasExcessiveMembers
        );
    }

    private void CheckPrivilegedGroupNesting()
    {
        bool hasNestedPrivileges = HasNestedPrivilegedGroups();

        AddFinding(
            "GRP-005",
            "Privileged Group Nesting",
            $"Nested privileged groups {(hasNestedPrivileges ? "detected" : "not detected")}",
            !hasNestedPrivileges ? SeverityLevel.Informational : SeverityLevel.High,
            CheckCategory.GroupPolicy,
            "Avoid nesting groups within privileged groups for clearer audit trails",
            "Privileged Groups",
            hasNestedPrivileges ? "Nesting detected" : "No nesting",
            "No nested privileges",
            !hasNestedPrivileges
        );
    }

    private async Task AuditLdapSecurityAsync()
    {
        await Task.Run(() =>
        {
            CheckLdapSigning();
            CheckLdapChannelBinding();
            CheckAnonymousLdapAccess();
            CheckLdapsCertificate();
        });
    }

    private void CheckLdapSigning()
    {
        bool isSigningRequired = IsLdapSigningRequired();

        AddFinding(
            "LDAP-001",
            "LDAP Signing Requirement",
            $"LDAP signing is {(isSigningRequired ? "required" : "not required")}",
            isSigningRequired ? SeverityLevel.Informational : SeverityLevel.High,
            CheckCategory.LdapSecurity,
            "Require LDAP signing to prevent man-in-the-middle attacks",
            "Domain Controller LDAP Policy",
            isSigningRequired ? "Required" : "Not Required",
            "Required",
            isSigningRequired
        );
    }

    private void CheckLdapChannelBinding()
    {
        bool isChannelBindingEnabled = IsLdapChannelBindingEnabled();

        AddFinding(
            "LDAP-002",
            "LDAP Channel Binding",
            $"LDAP channel binding is {(isChannelBindingEnabled ? "enabled" : "disabled")}",
            isChannelBindingEnabled ? SeverityLevel.Informational : SeverityLevel.High,
            CheckCategory.LdapSecurity,
            "Enable LDAP channel binding for enhanced authentication security",
            "Domain Controller LDAP Policy",
            isChannelBindingEnabled ? "Enabled" : "Disabled",
            "Enabled",
            isChannelBindingEnabled
        );
    }

    private void CheckAnonymousLdapAccess()
    {
        bool allowsAnonymous = AllowsAnonymousLdapAccess();

        AddFinding(
            "LDAP-003",
            "Anonymous LDAP Access",
            $"Anonymous LDAP access is {(allowsAnonymous ? "allowed" : "denied")}",
            !allowsAnonymous ? SeverityLevel.Informational : SeverityLevel.Critical,
            CheckCategory.LdapSecurity,
            "Disable anonymous LDAP access to prevent information disclosure",
            "Domain Controller LDAP Policy",
            allowsAnonymous ? "Allowed" : "Denied",
            "Denied",
            !allowsAnonymous
        );
    }

    private void CheckLdapsCertificate()
    {
        bool hasValidCert = HasValidLdapsCertificate();
        int daysUntilExpiry = GetLdapsCertificateDaysUntilExpiry();

        AddFinding(
            "LDAP-004",
            "LDAPS Certificate Status",
            hasValidCert 
                ? $"LDAPS certificate valid for {daysUntilExpiry} days" 
                : "No valid LDAPS certificate found",
            hasValidCert && daysUntilExpiry > 30 
                ? SeverityLevel.Informational 
                : SeverityLevel.High,
            CheckCategory.LdapSecurity,
            hasValidCert 
                ? "Renew certificate before expiration" 
                : "Install a valid LDAPS certificate",
            "Domain Controller Certificate",
            hasValidCert ? $"{daysUntilExpiry} days remaining" : "No certificate",
            "Valid certificate with 30+ days",
            hasValidCert && daysUntilExpiry > 30
        );
    }

    private async Task AuditAuditPoliciesAsync()
    {
        await Task.Run(() =>
        {
            CheckAccountLogonAuditing();
            CheckAccountManagementAuditing();
            CheckDirectoryServiceAuditing();
            CheckPrivilegeUseAuditing();
        });
    }

    private void CheckAccountLogonAuditing()
    {
        bool successAuditing = IsAccountLogonSuccessAudited();
        bool failureAuditing = IsAccountLogonFailureAudited();

        AddFinding(
            "AUD-001",
            "Account Logon Auditing",
            $"Success: {(successAuditing ? "Yes" : "No")}, Failure: {(failureAuditing ? "Yes" : "No")}",
            successAuditing && failureAuditing 
                ? SeverityLevel.Informational 
                : SeverityLevel.Medium,
            CheckCategory.AuditPolicy,
            "Enable both success and failure auditing for account logon events",
            "Domain Audit Policy",
            $"Success={successAuditing}, Failure={failureAuditing}",
            "Success=Yes, Failure=Yes",
            successAuditing && failureAuditing
        );
    }

    private void CheckAccountManagementAuditing()
    {
        bool successAuditing = IsAccountManagementSuccessAudited();
        bool failureAuditing = IsAccountManagementFailureAudited();

        AddFinding(
            "AUD-002",
            "Account Management Auditing",
            $"Success: {(successAuditing ? "Yes" : "No")}, Failure: {(failureAuditing ? "Yes" : "No")}",
            successAuditing && failureAuditing 
                ? SeverityLevel.Informational 
                : SeverityLevel.Medium,
            CheckCategory.AuditPolicy,
            "Enable both success and failure auditing for account management",
            "Domain Audit Policy",
            $"Success={successAuditing}, Failure={failureAuditing}",
            "Success=Yes, Failure=Yes",
            successAuditing && failureAuditing
        );
    }

    private void CheckDirectoryServiceAuditing()
    {
        bool isAudited = IsDirectoryServiceAudited();

        AddFinding(
            "AUD-003",
            "Directory Service Auditing",
            $"Directory service changes auditing is {(isAudited ? "enabled" : "disabled")}",
            isAudited ? SeverityLevel.Informational : SeverityLevel.High,
            CheckCategory.AuditPolicy,
            "Enable directory service access auditing for change tracking",
            "Domain Audit Policy",
            isAudited ? "Enabled" : "Disabled",
            "Enabled",
            isAudited
        );
    }

    private void CheckPrivilegeUseAuditing()
    {
        bool successAuditing = IsPrivilegeUseSuccessAudited();
        bool failureAuditing = IsPrivilegeUseFailureAudited();

        AddFinding(
            "AUD-004",
            "Privilege Use Auditing",
            $"Success: {(successAuditing ? "Yes" : "No")}, Failure: {(failureAuditing ? "Yes" : "No")}",
            failureAuditing 
                ? SeverityLevel.Informational 
                : SeverityLevel.Medium,
            CheckCategory.AuditPolicy,
            "Enable privilege use auditing to detect privilege escalation",
            "Domain Audit Policy",
            $"Success={successAuditing}, Failure={failureAuditing}",
            "Failure=Yes (minimum)",
            failureAuditing
        );
    }

    private async Task AuditTrustRelationshipsAsync()
    {
        await Task.Run(() =>
        {
            CheckForestTrusts();
            CheckExternalTrusts();
            CheckTrustAuthenticationLevel();
            CheckSidFiltering();
        });
    }

    private void CheckForestTrusts()
    {
        int forestTrustCount = GetForestTrustCount();

        AddFinding(
            "TRUST-001",
            "Forest Trust Relationships",
            $"Found {forestTrustCount} forest trust relationships",
            forestTrustCount < 5 ? SeverityLevel.Informational : SeverityLevel.Medium,
            CheckCategory.TrustRelationships,
            "Review and document all forest trusts, remove unnecessary trusts",
            "Forest Trusts",
            $"{forestTrustCount} trusts",
            "Minimal required trusts",
            forestTrustCount < 5
        );
    }

    private void CheckExternalTrusts()
    {
        int externalTrustCount = GetExternalTrustCount();

        AddFinding(
            "TRUST-002",
            "External Trust Relationships",
            $"Found {externalTrustCount} external trust relationships",
            externalTrustCount == 0 ? SeverityLevel.Informational : SeverityLevel.Medium,
            CheckCategory.TrustRelationships,
            "Review external trusts and ensure they are still required",
            "External Trusts",
            $"{externalTrustCount} trusts",
            "None or documented",
            externalTrustCount == 0
        );
    }

    private void CheckTrustAuthenticationLevel()
    {
        bool hasForestWideAuth = HasForestWideAuthentication();

        AddFinding(
            "TRUST-003",
            "Trust Authentication Level",
            $"Forest-wide authentication is {(hasForestWideAuth ? "enabled" : "disabled")}",
            !hasForestWideAuth ? SeverityLevel.Informational : SeverityLevel.High,
            CheckCategory.TrustRelationships,
            "Use selective authentication for trusts instead of forest-wide",
            "Trust Properties",
            hasForestWideAuth ? "Forest-wide" : "Selective",
            "Selective authentication",
            !hasForestWideAuth
        );
    }

    private void CheckSidFiltering()
    {
        bool isSidFilteringEnabled = IsSidFilteringEnabled();

        AddFinding(
            "TRUST-004",
            "SID Filtering on Trusts",
            $"SID filtering is {(isSidFilteringEnabled ? "enabled" : "disabled")}",
            isSidFilteringEnabled ? SeverityLevel.Informational : SeverityLevel.Critical,
            CheckCategory.TrustRelationships,
            "Enable SID filtering on all external trusts to prevent privilege escalation",
            "Trust Properties",
            isSidFilteringEnabled ? "Enabled" : "Disabled",
            "Enabled",
            isSidFilteringEnabled
        );
    }

    private async Task AuditServiceAccountsAsync()
    {
        await Task.Run(() =>
        {
            CheckServiceAccountPasswordPolicy();
            CheckServiceAccountPrivileges();
            CheckManagedServiceAccounts();
            CheckServiceAccountLogonRights();
        });
    }

    private void CheckServiceAccountPasswordPolicy()
    {
        int accountsWithoutPasswordExpiry = GetServiceAccountsWithoutPasswordExpiry();

        AddFinding(
            "SVC-001",
            "Service Account Password Expiry",
            $"{accountsWithoutPasswordExpiry} service accounts have non-expiring passwords",
            accountsWithoutPasswordExpiry == 0 ? SeverityLevel.Informational : SeverityLevel.Medium,
            CheckCategory.ServiceAccounts,
            "Use gMSA or configure password expiry for service accounts",
            "Service Accounts",
            $"{accountsWithoutPasswordExpiry} accounts",
            "0 accounts",
            accountsWithoutPasswordExpiry == 0
        );
    }

    private void CheckServiceAccountPrivileges()
    {
        int highPrivilegeCount = GetHighPrivilegeServiceAccountCount();

        AddFinding(
            "SVC-002",
            "Service Account Privileges",
            $"{highPrivilegeCount} service accounts have elevated privileges",
            highPrivilegeCount <= 2 ? SeverityLevel.Informational : SeverityLevel.High,
            CheckCategory.ServiceAccounts,
            "Apply least privilege principle to service accounts",
            "Service Accounts",
            $"{highPrivilegeCount} accounts",
            "Minimal required",
            highPrivilegeCount <= 2
        );
    }

    private void CheckManagedServiceAccounts()
    {
        int legacyCount = GetLegacyServiceAccountCount();
        int gmsaCount = GetGmsaCount();

        AddFinding(
            "SVC-003",
            "Managed Service Accounts Usage",
            $"Legacy: {legacyCount}, gMSA: {gmsaCount}",
            gmsaCount >= legacyCount ? SeverityLevel.Informational : SeverityLevel.Medium,
            CheckCategory.ServiceAccounts,
            "Migrate to Group Managed Service Accounts (gMSA) where possible",
            "Service Accounts",
            $"Legacy={legacyCount}, gMSA={gmsaCount}",
            "gMSA >= Legacy",
            gmsaCount >= legacyCount
        );
    }

    private void CheckServiceAccountLogonRights()
    {
        bool hasInteractiveLogon = HasServiceAccountInteractiveLogon();

        AddFinding(
            "SVC-004",
            "Service Account Logon Rights",
            $"Service accounts with interactive logon: {(hasInteractiveLogon ? "Yes" : "No")}",
            !hasInteractiveLogon ? SeverityLevel.Informational : SeverityLevel.High,
            CheckCategory.ServiceAccounts,
            "Remove interactive logon rights from service accounts",
            "Service Accounts",
            hasInteractiveLogon ? "Interactive logon allowed" : "Network logon only",
            "Network logon only",
            !hasInteractiveLogon
        );
    }

    #region Simulated Helper Methods

    private int GetPasswordMinimumLength() => 8;
    private bool IsPasswordComplexityEnabled() => true;
    private int GetPasswordHistorySize() => 12;
    private int GetMaximumPasswordAgeDays() => 42;
    private bool IsReversibleEncryptionEnabled() => false;

    private int GetAccountLockoutThreshold() => 0;
    private int GetAccountLockoutDurationMinutes() => 0;
    private int GetResetAccountLockoutCounterMinutes() => 30;
    private bool IsGuestAccountEnabled() => false;
    private string GetAdministratorAccountName() => "Administrator";

    private int GetMaxTicketLifetimeHours() => 10;
    private int GetMaxRenewableLifetimeDays() => 7;
    private int GetMaxServiceTicketAgeDays() => 1;
    private bool HasWeakKerberosEncryption() => true;

    private int GetDomainAdminsMemberCount() => 4;
    private int GetEnterpriseAdminsMemberCount() => 2;
    private int GetSchemaAdminsMemberCount() => 1;
    private int GetAdministratorsGroupMemberCount() => 8;
    private bool HasNestedPrivilegedGroups() => false;

    private bool IsLdapSigningRequired() => true;
    private bool IsLdapChannelBindingEnabled() => false;
    private bool AllowsAnonymousLdapAccess() => false;
    private bool HasValidLdapsCertificate() => true;
    private int GetLdapsCertificateDaysUntilExpiry() => 180;

    private bool IsAccountLogonSuccessAudited() => true;
    private bool IsAccountLogonFailureAudited() => true;
    private bool IsAccountManagementSuccessAudited() => true;
    private bool IsAccountManagementFailureAudited() => false;
    private bool IsDirectoryServiceAudited() => true;
    private bool IsPrivilegeUseSuccessAudited() => false;
    private bool IsPrivilegeUseFailureAudited() => true;

    private int GetForestTrustCount() => 2;
    private int GetExternalTrustCount() => 1;
    private bool HasForestWideAuthentication() => false;
    private bool IsSidFilteringEnabled() => true;

    private int GetServiceAccountsWithoutPasswordExpiry() => 5;
    private int GetHighPrivilegeServiceAccountCount() => 3;
    private int GetLegacyServiceAccountCount() => 8;
    private int GetGmsaCount() => 3;
    private bool HasServiceAccountInteractiveLogon() => false;

    #endregion
}
