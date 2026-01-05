using System.Text;
using System.Text.Json;
using AdSecAuditor.Models;

namespace AdSecAuditor.Services;

/// <summary>
/// Service for generating audit reports in various formats
/// </summary>
public class ReportGenerator
{
    private readonly AuditResult _result;

    public ReportGenerator(AuditResult result)
    {
        _result = result;
    }

    public string GenerateConsoleReport(bool verbose = false)
    {
        var sb = new StringBuilder();
        
        sb.AppendLine();
        sb.AppendLine("╔════════════════════════════════════════════════════════════════╗");
        sb.AppendLine("║         ACTIVE DIRECTORY SECURITY AUDIT REPORT                 ║");
        sb.AppendLine("╚════════════════════════════════════════════════════════════════╝");
        sb.AppendLine();

        GenerateHeaderSection(sb);
        GenerateSummarySection(sb);
        GenerateFindingsSection(sb, verbose);
        GenerateRecommendationsSection(sb);

        return sb.ToString();
    }

    public string GenerateJsonReport()
    {
        var options = new JsonSerializerOptions
        {
            WriteIndented = true,
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase
        };
        return JsonSerializer.Serialize(_result, options);
    }

    public string GenerateCsvReport()
    {
        var sb = new StringBuilder();
        
        sb.AppendLine("ID,Title,Description,Severity,Category,Recommendation,AffectedObject,CurrentValue,ExpectedValue,IsCompliant,Timestamp");
        
        foreach (var finding in _result.Findings)
        {
            sb.AppendLine($"{EscapeCsv(finding.Id)}," +
                         $"{EscapeCsv(finding.Title)}," +
                         $"{EscapeCsv(finding.Description)}," +
                         $"{finding.Severity}," +
                         $"{finding.Category}," +
                         $"{EscapeCsv(finding.Recommendation)}," +
                         $"{EscapeCsv(finding.AffectedObject)}," +
                         $"{EscapeCsv(finding.CurrentValue)}," +
                         $"{EscapeCsv(finding.ExpectedValue)}," +
                         $"{finding.IsCompliant}," +
                         $"{finding.Timestamp:yyyy-MM-ddTHH:mm:ssZ}");
        }

        return sb.ToString();
    }

    public string GenerateMarkdownReport()
    {
        var sb = new StringBuilder();
        
        sb.AppendLine("# Active Directory Security Audit Report");
        sb.AppendLine();
        sb.AppendLine($"**Domain:** {_result.DomainName}");
        sb.AppendLine($"**Audit Date:** {_result.AuditStartTime:yyyy-MM-dd HH:mm:ss} UTC");
        sb.AppendLine($"**Duration:** {(_result.AuditEndTime - _result.AuditStartTime).TotalSeconds:F2} seconds");
        sb.AppendLine();

        sb.AppendLine("## Executive Summary");
        sb.AppendLine();
        sb.AppendLine($"| Metric | Value |");
        sb.AppendLine("|--------|-------|");
        sb.AppendLine($"| Total Checks | {_result.TotalChecks} |");
        sb.AppendLine($"| Compliant | {_result.CompliantChecks} |");
        sb.AppendLine($"| Non-Compliant | {_result.NonCompliantChecks} |");
        sb.AppendLine($"| Compliance Rate | {_result.CompliancePercentage:F1}% |");
        sb.AppendLine();

        sb.AppendLine("### Findings by Severity");
        sb.AppendLine();
        sb.AppendLine("| Severity | Count |");
        sb.AppendLine("|----------|-------|");
        
        foreach (var severity in _result.SummaryBySeverity.OrderBy(x => x.Key))
        {
            sb.AppendLine($"| {severity.Key} | {severity.Value} |");
        }
        sb.AppendLine();

        sb.AppendLine("### Findings by Category");
        sb.AppendLine();
        sb.AppendLine("| Category | Count |");
        sb.AppendLine("|----------|-------|");
        
        foreach (var category in _result.SummaryByCategory.OrderBy(x => x.Key))
        {
            sb.AppendLine($"| {category.Key} | {category.Value} |");
        }
        sb.AppendLine();

        sb.AppendLine("## Detailed Findings");
        sb.AppendLine();

        var nonCompliantFindings = _result.Findings
            .Where(f => !f.IsCompliant)
            .OrderBy(f => f.Severity)
            .ThenBy(f => f.Category);

        foreach (var finding in nonCompliantFindings)
        {
            sb.AppendLine($"### [{finding.Severity}] {finding.Title}");
            sb.AppendLine();
            sb.AppendLine($"**ID:** {finding.Id}");
            sb.AppendLine($"**Category:** {finding.Category}");
            sb.AppendLine();
            sb.AppendLine($"**Description:** {finding.Description}");
            sb.AppendLine();
            sb.AppendLine($"| Property | Value |");
            sb.AppendLine("|----------|-------|");
            sb.AppendLine($"| Affected Object | {finding.AffectedObject} |");
            sb.AppendLine($"| Current Value | {finding.CurrentValue} |");
            sb.AppendLine($"| Expected Value | {finding.ExpectedValue} |");
            sb.AppendLine();
            sb.AppendLine($"> **Recommendation:** {finding.Recommendation}");
            sb.AppendLine();
        }

        return sb.ToString();
    }

    private void GenerateHeaderSection(StringBuilder sb)
    {
        sb.AppendLine($"Domain: {_result.DomainName}");
        sb.AppendLine($"Audit Start: {_result.AuditStartTime:yyyy-MM-dd HH:mm:ss} UTC");
        sb.AppendLine($"Audit End: {_result.AuditEndTime:yyyy-MM-dd HH:mm:ss} UTC");
        sb.AppendLine($"Duration: {(_result.AuditEndTime - _result.AuditStartTime).TotalSeconds:F2} seconds");
        sb.AppendLine();
        sb.AppendLine(new string('─', 64));
        sb.AppendLine();
    }

    private void GenerateSummarySection(StringBuilder sb)
    {
        sb.AppendLine("SUMMARY");
        sb.AppendLine(new string('─', 64));
        sb.AppendLine();
        sb.AppendLine($"  Total Checks:        {_result.TotalChecks}");
        sb.AppendLine($"  Compliant:           {_result.CompliantChecks}");
        sb.AppendLine($"  Non-Compliant:       {_result.NonCompliantChecks}");
        sb.AppendLine($"  Compliance Rate:     {_result.CompliancePercentage:F1}%");
        sb.AppendLine();

        sb.AppendLine("  Findings by Severity:");
        var severityOrder = new[] { "Critical", "High", "Medium", "Low", "Informational" };
        
        foreach (var severity in severityOrder)
        {
            if (_result.SummaryBySeverity.TryGetValue(severity, out int count))
            {
                var icon = severity switch
                {
                    "Critical" => "🔴",
                    "High" => "🟠",
                    "Medium" => "🟡",
                    "Low" => "🔵",
                    "Informational" => "⚪",
                    _ => "⚪"
                };
                sb.AppendLine($"    {icon} {severity,-15} {count}");
            }
        }
        sb.AppendLine();

        sb.AppendLine("  Findings by Category:");
        foreach (var category in _result.SummaryByCategory.OrderBy(x => x.Key))
        {
            sb.AppendLine($"    {category.Key,-25} {category.Value}");
        }
        sb.AppendLine();
    }

    private void GenerateFindingsSection(StringBuilder sb, bool verbose)
    {
        var nonCompliant = _result.Findings
            .Where(f => !f.IsCompliant)
            .OrderBy(f => f.Severity)
            .ThenBy(f => f.Category)
            .ToList();

        if (nonCompliant.Count == 0)
        {
            sb.AppendLine(new string('─', 64));
            sb.AppendLine();
            sb.AppendLine("✅ All checks passed! No security issues found.");
            sb.AppendLine();
            return;
        }

        sb.AppendLine(new string('─', 64));
        sb.AppendLine();
        sb.AppendLine($"SECURITY FINDINGS ({nonCompliant.Count} issues)");
        sb.AppendLine(new string('─', 64));
        sb.AppendLine();

        int findingNumber = 1;
        foreach (var finding in nonCompliant)
        {
            var severityIcon = finding.Severity switch
            {
                SeverityLevel.Critical => "🔴",
                SeverityLevel.High => "🟠",
                SeverityLevel.Medium => "🟡",
                SeverityLevel.Low => "🔵",
                _ => "⚪"
            };

            sb.AppendLine($"[{findingNumber:D2}] {severityIcon} [{finding.Severity}] {finding.Title}");
            sb.AppendLine($"    ID: {finding.Id}");
            sb.AppendLine($"    Category: {finding.Category}");
            sb.AppendLine($"    Description: {finding.Description}");
            
            if (verbose || !string.IsNullOrEmpty(finding.AffectedObject))
            {
                sb.AppendLine($"    Affected: {finding.AffectedObject}");
            }
            
            sb.AppendLine($"    Current: {finding.CurrentValue}");
            sb.AppendLine($"    Expected: {finding.ExpectedValue}");
            sb.AppendLine($"    → {finding.Recommendation}");
            sb.AppendLine();

            findingNumber++;
        }
    }

    private void GenerateRecommendationsSection(StringBuilder sb)
    {
        var criticalFindings = _result.Findings
            .Where(f => !f.IsCompliant && f.Severity == SeverityLevel.Critical)
            .ToList();

        var highFindings = _result.Findings
            .Where(f => !f.IsCompliant && f.Severity == SeverityLevel.High)
            .ToList();

        if (criticalFindings.Count > 0 || highFindings.Count > 0)
        {
            sb.AppendLine(new string('─', 64));
            sb.AppendLine();
            sb.AppendLine("PRIORITY ACTIONS");
            sb.AppendLine(new string('─', 64));
            sb.AppendLine();

            if (criticalFindings.Count > 0)
            {
                sb.AppendLine("  CRITICAL (Immediate Action Required):");
                foreach (var finding in criticalFindings.Take(5))
                {
                    sb.AppendLine($"    • {finding.Title}");
                }
                sb.AppendLine();
            }

            if (highFindings.Count > 0)
            {
                sb.AppendLine("  HIGH (Action Required Within 7 Days):");
                foreach (var finding in highFindings.Take(5))
                {
                    sb.AppendLine($"    • {finding.Title}");
                }
                sb.AppendLine();
            }
        }

        sb.AppendLine(new string('═', 64));
        sb.AppendLine("End of Report");
        sb.AppendLine(new string('═', 64));
    }

    private static string EscapeCsv(string value)
    {
        if (string.IsNullOrEmpty(value))
            return string.Empty;
        
        if (value.Contains(',') || value.Contains('"') || value.Contains('\n'))
        {
            return $"\"{value.Replace("\"", "\"\"")}\"";
        }
        
        return value;
    }
}
