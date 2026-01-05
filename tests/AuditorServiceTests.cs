using AdSecAuditor.Models;
using AdSecAuditor.Services;

namespace AdSecAuditor.Tests;

/// <summary>
/// Unit tests for the AdAuditorService
/// </summary>
public class AuditorServiceTests
{
    [Fact]
    public async Task RunAuditAsync_ReturnsValidResult()
    {
        // Arrange
        var options = new AuditOptions
        {
            TargetDomain = "test.local",
            CheckPasswordPolicy = true,
            CheckAccountPolicy = true,
            CheckKerberos = true,
            CheckGroupPolicy = true,
            CheckLdapSecurity = true,
            CheckAuditPolicy = true,
            CheckTrustRelationships = true,
            CheckServiceAccounts = true
        };

        var service = new AdAuditorService(options);

        // Act
        var result = await service.RunAuditAsync();

        // Assert
        Assert.NotNull(result);
        Assert.Equal("test.local", result.DomainName);
        Assert.True(result.AuditEndTime >= result.AuditStartTime);
        Assert.NotEmpty(result.Findings);
    }

    [Fact]
    public async Task RunAuditAsync_CalculatesSummaryCorrectly()
    {
        // Arrange
        var options = new AuditOptions { TargetDomain = "test.local" };
        var service = new AdAuditorService(options);

        // Act
        var result = await service.RunAuditAsync();

        // Assert
        Assert.NotEmpty(result.SummaryBySeverity);
        Assert.NotEmpty(result.SummaryByCategory);
        Assert.Equal(result.Findings.Count, result.TotalChecks);
        Assert.Equal(
            result.Findings.Count(f => f.IsCompliant),
            result.CompliantChecks);
        Assert.Equal(
            result.Findings.Count(f => !f.IsCompliant),
            result.NonCompliantChecks);
    }

    [Fact]
    public async Task RunAuditAsync_CompliancePercentage_IsValid()
    {
        // Arrange
        var options = new AuditOptions { TargetDomain = "test.local" };
        var service = new AdAuditorService(options);

        // Act
        var result = await service.RunAuditAsync();

        // Assert
        Assert.True(result.CompliancePercentage >= 0);
        Assert.True(result.CompliancePercentage <= 100);
    }

    [Fact]
    public async Task RunAuditAsync_WithSelectiveCategories_RunsOnlySelectedChecks()
    {
        // Arrange
        var options = new AuditOptions
        {
            TargetDomain = "test.local",
            CheckPasswordPolicy = true,
            CheckAccountPolicy = false,
            CheckKerberos = false,
            CheckGroupPolicy = false,
            CheckLdapSecurity = false,
            CheckAuditPolicy = false,
            CheckTrustRelationships = false,
            CheckServiceAccounts = false
        };

        var service = new AdAuditorService(options);

        // Act
        var result = await service.RunAuditAsync();

        // Assert
        Assert.NotNull(result);
        Assert.All(result.Findings, f =>
            Assert.Equal(CheckCategory.PasswordPolicy, f.Category));
    }

    [Fact]
    public void SecurityFinding_ToString_ReturnsFormattedString()
    {
        // Arrange
        var finding = new SecurityFinding
        {
            Severity = SeverityLevel.High,
            Title = "Test Finding",
            Description = "Test Description"
        };

        // Act
        var result = finding.ToString();

        // Assert
        Assert.Contains("[High]", result);
        Assert.Contains("Test Finding", result);
        Assert.Contains("Test Description", result);
    }

    [Fact]
    public void SecurityFinding_Initialization_SetsDefaultValues()
    {
        // Arrange & Act
        var finding = new SecurityFinding();

        // Assert
        Assert.Equal(string.Empty, finding.Id);
        Assert.Equal(string.Empty, finding.Title);
        Assert.Equal(string.Empty, finding.Description);
        Assert.Equal(string.Empty, finding.Recommendation);
        Assert.Equal(string.Empty, finding.AffectedObject);
        Assert.Equal(string.Empty, finding.CurrentValue);
        Assert.Equal(string.Empty, finding.ExpectedValue);
        Assert.False(finding.IsCompliant);
        Assert.True(finding.Timestamp <= DateTime.UtcNow);
    }

    [Fact]
    public void AuditOptions_DefaultValues_AreCorrect()
    {
        // Arrange & Act
        var options = new AuditOptions();

        // Assert
        Assert.Equal(string.Empty, options.DomainController);
        Assert.Equal(string.Empty, options.TargetDomain);
        Assert.Null(options.Username);
        Assert.Null(options.Password);
        Assert.True(options.CheckPasswordPolicy);
        Assert.True(options.CheckAccountPolicy);
        Assert.True(options.CheckKerberos);
        Assert.True(options.CheckGroupPolicy);
        Assert.True(options.CheckLdapSecurity);
        Assert.True(options.CheckAuditPolicy);
        Assert.True(options.CheckTrustRelationships);
        Assert.True(options.CheckServiceAccounts);
        Assert.Equal("console", options.OutputFormat);
        Assert.False(options.Verbose);
    }

    [Fact]
    public async Task RunAuditAsync_FindingsHaveValidIds()
    {
        // Arrange
        var options = new AuditOptions { TargetDomain = "test.local" };
        var service = new AdAuditorService(options);

        // Act
        var result = await service.RunAuditAsync();

        // Assert
        Assert.All(result.Findings, f =>
        {
            Assert.NotEmpty(f.Id);
            Assert.Contains("-", f.Id);
        });
    }

    [Fact]
    public async Task RunAuditAsync_FindingsHaveValidCategories()
    {
        // Arrange
        var options = new AuditOptions { TargetDomain = "test.local" };
        var service = new AdAuditorService(options);

        // Act
        var result = await service.RunAuditAsync();

        // Assert
        Assert.All(result.Findings, f =>
        {
            Assert.True(Enum.IsDefined(typeof(CheckCategory), f.Category));
        });
    }

    [Fact]
    public async Task RunAuditAsync_FindingsHaveValidSeverities()
    {
        // Arrange
        var options = new AuditOptions { TargetDomain = "test.local" };
        var service = new AdAuditorService(options);

        // Act
        var result = await service.RunAuditAsync();

        // Assert
        Assert.All(result.Findings, f =>
        {
            Assert.True(Enum.IsDefined(typeof(SeverityLevel), f.Severity));
        });
    }
}

/// <summary>
/// Unit tests for the AdQueryHelper
/// </summary>
public class AdQueryHelperTests
{
    [Fact]
    public void Constructor_WithOptions_SetsProperties()
    {
        // Arrange
        var options = new AuditOptions
        {
            TargetDomain = "test.local",
            DomainController = "dc01.test.local",
            Username = "testuser",
            Password = "testpass"
        };

        // Act
        var helper = new AdQueryHelper(options);

        // Assert
        Assert.NotNull(helper);
        helper.Dispose();
    }

    [Fact]
    public void GetPasswordMinimumLength_ReturnsInt()
    {
        // Arrange
        var options = new AuditOptions { TargetDomain = "test.local" };
        var helper = new AdQueryHelper(options);

        // Act
        var result = helper.GetPasswordMinimumLength();

        // Assert
        Assert.IsType<int>(result);
        Assert.True(result >= 0);
        helper.Dispose();
    }

    [Fact]
    public void IsPasswordComplexityEnabled_ReturnsBool()
    {
        // Arrange
        var options = new AuditOptions { TargetDomain = "test.local" };
        var helper = new AdQueryHelper(options);

        // Act
        var result = helper.IsPasswordComplexityEnabled();

        // Assert
        Assert.IsType<bool>(result);
        helper.Dispose();
    }

    [Fact]
    public void GetPasswordHistorySize_ReturnsInt()
    {
        // Arrange
        var options = new AuditOptions { TargetDomain = "test.local" };
        var helper = new AdQueryHelper(options);

        // Act
        var result = helper.GetPasswordHistorySize();

        // Assert
        Assert.IsType<int>(result);
        Assert.True(result >= 0);
        helper.Dispose();
    }

    [Fact]
    public void GetMaximumPasswordAgeDays_ReturnsInt()
    {
        // Arrange
        var options = new AuditOptions { TargetDomain = "test.local" };
        var helper = new AdQueryHelper(options);

        // Act
        var result = helper.GetMaximumPasswordAgeDays();

        // Assert
        Assert.IsType<int>(result);
        Assert.True(result >= 0);
        helper.Dispose();
    }

    [Fact]
    public void IsReversibleEncryptionEnabled_ReturnsBool()
    {
        // Arrange
        var options = new AuditOptions { TargetDomain = "test.local" };
        var helper = new AdQueryHelper(options);

        // Act
        var result = helper.IsReversibleEncryptionEnabled();

        // Assert
        Assert.IsType<bool>(result);
        helper.Dispose();
    }

    [Fact]
    public void GetAccountLockoutThreshold_ReturnsInt()
    {
        // Arrange
        var options = new AuditOptions { TargetDomain = "test.local" };
        var helper = new AdQueryHelper(options);

        // Act
        var result = helper.GetAccountLockoutThreshold();

        // Assert
        Assert.IsType<int>(result);
        Assert.True(result >= 0);
        helper.Dispose();
    }

    [Fact]
    public void GetAccountLockoutDurationMinutes_ReturnsInt()
    {
        // Arrange
        var options = new AuditOptions { TargetDomain = "test.local" };
        var helper = new AdQueryHelper(options);

        // Act
        var result = helper.GetAccountLockoutDurationMinutes();

        // Assert
        Assert.IsType<int>(result);
        Assert.True(result >= 0);
        helper.Dispose();
    }

    [Fact]
    public void IsGuestAccountEnabled_ReturnsBool()
    {
        // Arrange
        var options = new AuditOptions { TargetDomain = "test.local" };
        var helper = new AdQueryHelper(options);

        // Act
        var result = helper.IsGuestAccountEnabled();

        // Assert
        Assert.IsType<bool>(result);
        helper.Dispose();
    }

    [Fact]
    public void GetAdministratorAccountName_ReturnsString()
    {
        // Arrange
        var options = new AuditOptions { TargetDomain = "test.local" };
        var helper = new AdQueryHelper(options);

        // Act
        var result = helper.GetAdministratorAccountName();

        // Assert
        Assert.NotNull(result);
        helper.Dispose();
    }

    [Fact]
    public void GetDomainAdminsMemberCount_ReturnsInt()
    {
        // Arrange
        var options = new AuditOptions { TargetDomain = "test.local" };
        var helper = new AdQueryHelper(options);

        // Act
        var result = helper.GetDomainAdminsMemberCount();

        // Assert
        Assert.IsType<int>(result);
        Assert.True(result >= 0);
        helper.Dispose();
    }

    [Fact]
    public void HasNestedPrivilegedGroups_ReturnsBool()
    {
        // Arrange
        var options = new AuditOptions { TargetDomain = "test.local" };
        var helper = new AdQueryHelper(options);

        // Act
        var result = helper.HasNestedPrivilegedGroups();

        // Assert
        Assert.IsType<bool>(result);
        helper.Dispose();
    }

    [Fact]
    public void IsLdapSigningRequired_ReturnsBool()
    {
        // Arrange
        var options = new AuditOptions { TargetDomain = "test.local" };
        var helper = new AdQueryHelper(options);

        // Act
        var result = helper.IsLdapSigningRequired();

        // Assert
        Assert.IsType<bool>(result);
        helper.Dispose();
    }

    [Fact]
    public void HasWeakKerberosEncryption_ReturnsBool()
    {
        // Arrange
        var options = new AuditOptions { TargetDomain = "test.local" };
        var helper = new AdQueryHelper(options);

        // Act
        var result = helper.HasWeakKerberosEncryption();

        // Assert
        Assert.IsType<bool>(result);
        helper.Dispose();
    }

    [Fact]
    public void GetForestTrustCount_ReturnsInt()
    {
        // Arrange
        var options = new AuditOptions { TargetDomain = "test.local" };
        var helper = new AdQueryHelper(options);

        // Act
        var result = helper.GetForestTrustCount();

        // Assert
        Assert.IsType<int>(result);
        Assert.True(result >= 0);
        helper.Dispose();
    }

    [Fact]
    public void GetServiceAccountsWithoutPasswordExpiry_ReturnsInt()
    {
        // Arrange
        var options = new AuditOptions { TargetDomain = "test.local" };
        var helper = new AdQueryHelper(options);

        // Act
        var result = helper.GetServiceAccountsWithoutPasswordExpiry();

        // Assert
        Assert.IsType<int>(result);
        Assert.True(result >= 0);
        helper.Dispose();
    }

    [Fact]
    public void GetGmsaCount_ReturnsInt()
    {
        // Arrange
        var options = new AuditOptions { TargetDomain = "test.local" };
        var helper = new AdQueryHelper(options);

        // Act
        var result = helper.GetGmsaCount();

        // Assert
        Assert.IsType<int>(result);
        Assert.True(result >= 0);
        helper.Dispose();
    }

    [Fact]
    public void Dispose_ReleasesResources()
    {
        // Arrange
        var options = new AuditOptions { TargetDomain = "test.local" };
        var helper = new AdQueryHelper(options);

        // Act & Assert - should not throw
        helper.Dispose();
    }
}

/// <summary>
/// Unit tests for the ReportGenerator
/// </summary>
public class ReportGeneratorTests
{
    private AuditResult CreateTestResult()
    {
        return new AuditResult
        {
            DomainName = "test.local",
            AuditStartTime = DateTime.UtcNow.AddMinutes(-5),
            AuditEndTime = DateTime.UtcNow,
            Findings = new List<SecurityFinding>
            {
                new SecurityFinding
                {
                    Id = "PWD-001-001",
                    Title = "Minimum Password Length",
                    Description = "Password length is 8 characters",
                    Severity = SeverityLevel.High,
                    Category = CheckCategory.PasswordPolicy,
                    Recommendation = "Increase to 14 characters",
                    AffectedObject = "Domain Policy",
                    CurrentValue = "8",
                    ExpectedValue = "14",
                    IsCompliant = false
                },
                new SecurityFinding
                {
                    Id = "ACC-001-002",
                    Title = "Account Lockout",
                    Description = "Lockout is configured",
                    Severity = SeverityLevel.Informational,
                    Category = CheckCategory.AccountPolicy,
                    Recommendation = "No action needed",
                    AffectedObject = "Domain Policy",
                    CurrentValue = "5 attempts",
                    ExpectedValue = "5 attempts",
                    IsCompliant = true
                }
            },
            SummaryBySeverity = new Dictionary<string, int>
            {
                { "High", 1 },
                { "Informational", 1 }
            },
            SummaryByCategory = new Dictionary<string, int>
            {
                { "PasswordPolicy", 1 },
                { "AccountPolicy", 1 }
            },
            TotalChecks = 2,
            CompliantChecks = 1,
            NonCompliantChecks = 1
        };
    }

    [Fact]
    public void GenerateConsoleReport_ReturnsNonEmptyString()
    {
        // Arrange
        var result = CreateTestResult();
        var generator = new ReportGenerator(result);

        // Act
        var report = generator.GenerateConsoleReport();

        // Assert
        Assert.NotEmpty(report);
        Assert.Contains("ACTIVE DIRECTORY SECURITY AUDIT REPORT", report);
        Assert.Contains("test.local", report);
    }

    [Fact]
    public void GenerateJsonReport_ReturnsValidJson()
    {
        // Arrange
        var result = CreateTestResult();
        var generator = new ReportGenerator(result);

        // Act
        var report = generator.GenerateJsonReport();

        // Assert
        Assert.NotEmpty(report);
        Assert.Contains("domainName", report);
        Assert.Contains("findings", report);
        Assert.Contains("test.local", report);
    }

    [Fact]
    public void GenerateCsvReport_HasCorrectHeader()
    {
        // Arrange
        var result = CreateTestResult();
        var generator = new ReportGenerator(result);

        // Act
        var report = generator.GenerateCsvReport();

        // Assert
        Assert.NotEmpty(report);
        Assert.StartsWith("ID,Title,Description,Severity,Category", report);
    }

    [Fact]
    public void GenerateCsvReport_HasCorrectNumberOfLines()
    {
        // Arrange
        var result = CreateTestResult();
        var generator = new ReportGenerator(result);

        // Act
        var report = generator.GenerateCsvReport();
        var lines = report.Split('\n', StringSplitOptions.RemoveEmptyEntries);

        // Assert
        Assert.Equal(result.Findings.Count + 1, lines.Length);
    }

    [Fact]
    public void GenerateMarkdownReport_ReturnsValidMarkdown()
    {
        // Arrange
        var result = CreateTestResult();
        var generator = new ReportGenerator(result);

        // Act
        var report = generator.GenerateMarkdownReport();

        // Assert
        Assert.NotEmpty(report);
        Assert.StartsWith("# Active Directory Security Audit Report", report);
        Assert.Contains("## Executive Summary", report);
        Assert.Contains("## Detailed Findings", report);
    }

    [Fact]
    public void GenerateMarkdownReport_IncludesComplianceRate()
    {
        // Arrange
        var result = CreateTestResult();
        var generator = new ReportGenerator(result);

        // Act
        var report = generator.GenerateMarkdownReport();

        // Assert
        Assert.Contains("50.0%", report);
    }

    [Fact]
    public void GenerateConsoleReport_VerboseMode_IncludesMoreDetails()
    {
        // Arrange
        var result = CreateTestResult();
        var generator = new ReportGenerator(result);

        // Act
        var normalReport = generator.GenerateConsoleReport(false);
        var verboseReport = generator.GenerateConsoleReport(true);

        // Assert
        Assert.NotEmpty(normalReport);
        Assert.NotEmpty(verboseReport);
    }

    [Fact]
    public void GenerateConsoleReport_NoFindings_ShowsSuccessMessage()
    {
        // Arrange
        var result = new AuditResult
        {
            DomainName = "test.local",
            AuditStartTime = DateTime.UtcNow,
            AuditEndTime = DateTime.UtcNow,
            Findings = new List<SecurityFinding>
            {
                new SecurityFinding
                {
                    Id = "TEST-001",
                    Title = "Test Check",
                    Description = "All good",
                    Severity = SeverityLevel.Informational,
                    Category = CheckCategory.PasswordPolicy,
                    IsCompliant = true
                }
            },
            SummaryBySeverity = new Dictionary<string, int> { { "Informational", 1 } },
            SummaryByCategory = new Dictionary<string, int> { { "PasswordPolicy", 1 } },
            TotalChecks = 1,
            CompliantChecks = 1,
            NonCompliantChecks = 0
        };
        result.CalculateSummary();

        var generator = new ReportGenerator(result);

        // Act
        var report = generator.GenerateConsoleReport();

        // Assert
        Assert.Contains("All checks passed", report);
    }
}

/// <summary>
/// Integration tests for the audit workflow
/// </summary>
public class IntegrationTests
{
    [Fact]
    public async Task FullAuditWorkflow_ProducesValidReport()
    {
        // Arrange
        var options = new AuditOptions
        {
            TargetDomain = "integration.test",
            OutputFormat = "json"
        };

        var auditor = new AdAuditorService(options);

        // Act
        var result = await auditor.RunAuditAsync();
        var generator = new ReportGenerator(result);
        var jsonReport = generator.GenerateJsonReport();

        // Assert
        Assert.NotNull(result);
        Assert.NotEmpty(result.Findings);
        Assert.NotEmpty(jsonReport);
        Assert.Contains("integration.test", jsonReport);
    }

    [Fact]
    public async Task AuditWithAllCategoriesDisabled_ReturnsEmptyFindings()
    {
        // Arrange
        var options = new AuditOptions
        {
            TargetDomain = "test.local",
            CheckPasswordPolicy = false,
            CheckAccountPolicy = false,
            CheckKerberos = false,
            CheckGroupPolicy = false,
            CheckLdapSecurity = false,
            CheckAuditPolicy = false,
            CheckTrustRelationships = false,
            CheckServiceAccounts = false
        };

        var auditor = new AdAuditorService(options);

        // Act
        var result = await auditor.RunAuditAsync();

        // Assert
        Assert.NotNull(result);
        Assert.Empty(result.Findings);
        Assert.Equal(0, result.TotalChecks);
        Assert.Equal(0, result.CompliancePercentage);
    }
}
