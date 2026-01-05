namespace AdSecAuditor.Models;

/// <summary>
/// Severity levels for security findings
/// </summary>
public enum SeverityLevel
{
    Critical,
    High,
    Medium,
    Low,
    Informational
}

/// <summary>
/// Categories of security checks
/// </summary>
public enum CheckCategory
{
    PasswordPolicy,
    AccountPolicy,
    Kerberos,
    GroupPolicy,
    LdapSecurity,
    AuditPolicy,
    TrustRelationships,
    ServiceAccounts
}

/// <summary>
/// Represents a security finding from an audit check
/// </summary>
public class SecurityFinding
{
    public string Id { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public SeverityLevel Severity { get; set; }
    public CheckCategory Category { get; set; }
    public string Recommendation { get; set; } = string.Empty;
    public string AffectedObject { get; set; } = string.Empty;
    public string CurrentValue { get; set; } = string.Empty;
    public string ExpectedValue { get; set; } = string.Empty;
    public bool IsCompliant { get; set; }
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;

    public override string ToString()
    {
        return $"[{Severity}] {Title}: {Description}";
    }
}

/// <summary>
/// Represents the result of an audit operation
/// </summary>
public class AuditResult
{
    public string DomainName { get; set; } = string.Empty;
    public DateTime AuditStartTime { get; set; }
    public DateTime AuditEndTime { get; set; }
    public List<SecurityFinding> Findings { get; set; } = new();
    public Dictionary<string, int> SummaryBySeverity { get; set; } = new();
    public Dictionary<string, int> SummaryByCategory { get; set; } = new();
    public int TotalChecks { get; set; }
    public int CompliantChecks { get; set; }
    public int NonCompliantChecks { get; set; }

    public double CompliancePercentage => TotalChecks > 0 
        ? (double)CompliantChecks / TotalChecks * 100 
        : 0;

    public void CalculateSummary()
    {
        SummaryBySeverity = Findings
            .GroupBy(f => f.Severity.ToString())
            .ToDictionary(g => g.Key, g => g.Count());

        SummaryByCategory = Findings
            .GroupBy(f => f.Category.ToString())
            .ToDictionary(g => g.Key, g => g.Count());

        TotalChecks = Findings.Count;
        CompliantChecks = Findings.Count(f => f.IsCompliant);
        NonCompliantChecks = Findings.Count(f => !f.IsCompliant);
    }
}

/// <summary>
/// Configuration options for the audit
/// </summary>
public class AuditOptions
{
    public string DomainController { get; set; } = string.Empty;
    public string TargetDomain { get; set; } = string.Empty;
    public string? Username { get; set; }
    public string? Password { get; set; }
    public List<CheckCategory> CategoriesToCheck { get; set; } = new();
    public bool CheckPasswordPolicy { get; set; } = true;
    public bool CheckAccountPolicy { get; set; } = true;
    public bool CheckKerberos { get; set; } = true;
    public bool CheckGroupPolicy { get; set; } = true;
    public bool CheckLdapSecurity { get; set; } = true;
    public bool CheckAuditPolicy { get; set; } = true;
    public bool CheckTrustRelationships { get; set; } = true;
    public bool CheckServiceAccounts { get; set; } = true;
    public string OutputFormat { get; set; } = "console";
    public string? OutputFile { get; set; }
    public bool Verbose { get; set; }
}
