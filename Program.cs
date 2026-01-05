using System.Diagnostics;
using System.Reflection;
using AdSecAuditor.Models;
using AdSecAuditor.Services;

namespace AdSecAuditor;

/// <summary>
/// Active Directory Security Auditor - Main Entry Point
/// 
/// A comprehensive tool for auditing Active Directory security configurations
/// and identifying potential vulnerabilities in domain environments.
/// </summary>
public class Program
{
    private static readonly string Version = Assembly.GetExecutingAssembly()
        .GetName().Version?.ToString() ?? "1.0.0";

    public static async Task<int> Main(string[] args)
    {
        DisplayBanner();

        if (args.Length == 0 || args.Contains("--help") || args.Contains("-h"))
        {
            DisplayHelp();
            return 0;
        }

        if (args.Contains("--version") || args.Contains("-v"))
        {
            Console.WriteLine($"ad-sec-auditor version {Version}");
            return 0;
        }

        try
        {
            var options = ParseArguments(args);
            
            if (options == null)
            {
                return 1;
            }

            if (args.Contains("--list-checks"))
            {
                DisplayAvailableChecks();
                return 0;
            }

            Console.WriteLine();
            Console.WriteLine("Starting Active Directory Security Audit...");
            Console.WriteLine(new string('-', 60));
            Console.WriteLine();

            var stopwatch = Stopwatch.StartNew();

            var auditor = new AdAuditorService(options);
            var result = await auditor.RunAuditAsync();

            stopwatch.Stop();

            Console.WriteLine($"Audit completed in {stopwatch.Elapsed.TotalSeconds:F2} seconds");
            Console.WriteLine();

            var reportGenerator = new ReportGenerator(result);

            string outputFormat = options.OutputFormat.ToLowerInvariant();
            
            switch (outputFormat)
            {
                case "json":
                    var jsonReport = reportGenerator.GenerateJsonReport();
                    if (!string.IsNullOrEmpty(options.OutputFile))
                    {
                        await File.WriteAllTextAsync(options.OutputFile, jsonReport);
                        Console.WriteLine($"JSON report saved to: {options.OutputFile}");
                    }
                    else
                    {
                        Console.WriteLine(jsonReport);
                    }
                    break;

                case "csv":
                    var csvReport = reportGenerator.GenerateCsvReport();
                    if (!string.IsNullOrEmpty(options.OutputFile))
                    {
                        await File.WriteAllTextAsync(options.OutputFile, csvReport);
                        Console.WriteLine($"CSV report saved to: {options.OutputFile}");
                    }
                    else
                    {
                        Console.WriteLine(csvReport);
                    }
                    break;

                case "markdown":
                case "md":
                    var mdReport = reportGenerator.GenerateMarkdownReport();
                    if (!string.IsNullOrEmpty(options.OutputFile))
                    {
                        await File.WriteAllTextAsync(options.OutputFile, mdReport);
                        Console.WriteLine($"Markdown report saved to: {options.OutputFile}");
                    }
                    else
                    {
                        Console.WriteLine(mdReport);
                    }
                    break;

                default:
                    var consoleReport = reportGenerator.GenerateConsoleReport(options.Verbose);
                    Console.WriteLine(consoleReport);
                    
                    if (!string.IsNullOrEmpty(options.OutputFile))
                    {
                        await File.WriteAllTextAsync(options.OutputFile, consoleReport);
                        Console.WriteLine($"Report saved to: {options.OutputFile}");
                    }
                    break;
            }

            Console.WriteLine();
            DisplaySummary(result);

            return result.NonCompliantChecks > 0 ? 1 : 0;
        }
        catch (Exception ex)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"Error: {ex.Message}");
            Console.ResetColor();
            
            if (args.Contains("--debug"))
            {
                Console.WriteLine();
                Console.WriteLine($"Stack Trace: {ex.StackTrace}");
            }
            
            return 2;
        }
    }

    private static void DisplayBanner()
    {
        Console.WriteLine();
        Console.WriteLine("╔═══════════════════════════════════════════════════════════╗");
        Console.WriteLine("║                                                           ║");
        Console.WriteLine("║     _    ____  ____   ____    _    ____ _____ ___ ____    ║");
        Console.WriteLine("║    / \\  |  _ \\/ ___| / ___|  / \\  / ___|_   _|_ _/ ___|   ║");
        Console.WriteLine("║   / _ \\ | |_) \\___ \\ \\___ \\ / _ \\ \\___ \\ | |  | | |  _    ║");
        Console.WriteLine("║  / ___ \\|  _ < ___) | ___) / ___ \\ ___) || |  | | |_| |   ║");
        Console.WriteLine("║ /_/   \\_\\_| \\_\\____/ |____/_/   \\_\\____/ |_| |___\\____|   ║");
        Console.WriteLine("║                                                           ║");
        Console.WriteLine("║              Active Directory Security Auditor            ║");
        Console.WriteLine($"║                      Version {Version,-12}                 ║");
        Console.WriteLine("╚═══════════════════════════════════════════════════════════╝");
        Console.WriteLine();
    }

    private static void DisplayHelp()
    {
        Console.WriteLine();
        Console.WriteLine("USAGE:");
        Console.WriteLine("  ad-sec-auditor [OPTIONS]");
        Console.WriteLine();
        Console.WriteLine("OPTIONS:");
        Console.WriteLine("  -d, --domain <name>       Target domain to audit");
        Console.WriteLine("  -dc, --dc <server>        Domain controller to connect to");
        Console.WriteLine("  -u, --username <user>     Username for authentication");
        Console.WriteLine("  -p, --password <pass>     Password for authentication");
        Console.WriteLine();
        Console.WriteLine("  --categories <list>       Comma-separated list of categories:");
        Console.WriteLine("                            password,account,kerberos,group,ldap,");
        Console.WriteLine("                            audit,trust,service");
        Console.WriteLine();
        Console.WriteLine("  --no-password-policy      Skip password policy checks");
        Console.WriteLine("  --no-account-policy       Skip account policy checks");
        Console.WriteLine("  --no-kerberos             Skip Kerberos checks");
        Console.WriteLine("  --no-group-policy         Skip group policy checks");
        Console.WriteLine("  --no-ldap-security        Skip LDAP security checks");
        Console.WriteLine("  --no-audit-policy         Skip audit policy checks");
        Console.WriteLine("  --no-trust                Skip trust relationship checks");
        Console.WriteLine("  --no-service-accounts     Skip service account checks");
        Console.WriteLine();
        Console.WriteLine("  -f, --format <format>     Output format: console, json, csv, markdown");
        Console.WriteLine("  -o, --output <file>       Output file path");
        Console.WriteLine("  -v, --verbose             Enable verbose output");
        Console.WriteLine("  --debug                   Show debug information on errors");
        Console.WriteLine();
        Console.WriteLine("  --list-checks             List all available security checks");
        Console.WriteLine("  -h, --help                Show this help message");
        Console.WriteLine("  --version                 Show version information");
        Console.WriteLine();
        Console.WriteLine("EXAMPLES:");
        Console.WriteLine("  ad-sec-auditor --domain contoso.com");
        Console.WriteLine("  ad-sec-auditor -d contoso.com -f json -o report.json");
        Console.WriteLine("  ad-sec-auditor --categories password,account,kerberos");
        Console.WriteLine("  ad-sec-auditor --no-service-accounts --verbose");
        Console.WriteLine();
        Console.WriteLine("EXIT CODES:");
        Console.WriteLine("  0 - All checks passed (compliant)");
        Console.WriteLine("  1 - Security issues found (non-compliant)");
        Console.WriteLine("  2 - Error during execution");
        Console.WriteLine();
    }

    private static void DisplayAvailableChecks()
    {
        Console.WriteLine();
        Console.WriteLine("AVAILABLE SECURITY CHECKS:");
        Console.WriteLine(new string('─', 70));
        Console.WriteLine();

        var checks = new Dictionary<string, List<(string Id, string Name, string Description)>>
        {
            ["Password Policy"] = new()
            {
                ("PWD-001", "Minimum Password Length", "Checks minimum password length requirement"),
                ("PWD-002", "Password Complexity", "Verifies password complexity is enabled"),
                ("PWD-003", "Password History", "Checks password history size"),
                ("PWD-004", "Maximum Password Age", "Verifies password expiration policy"),
                ("PWD-005", "Reversible Encryption", "Checks for reversible encryption storage")
            },
            ["Account Policy"] = new()
            {
                ("ACC-001", "Account Lockout Threshold", "Checks lockout threshold setting"),
                ("ACC-002", "Account Lockout Duration", "Verifies lockout duration"),
                ("ACC-003", "Reset Lockout Counter", "Checks lockout counter reset time"),
                ("ACC-004", "Guest Account Status", "Verifies guest account is disabled"),
                ("ACC-005", "Administrator Rename", "Checks if admin account is renamed")
            },
            ["Kerberos"] = new()
            {
                ("KERB-001", "Max Ticket Lifetime", "Checks maximum ticket lifetime"),
                ("KERB-002", "Max Renewable Lifetime", "Verifies renewable lifetime"),
                ("KERB-003", "Max Service Ticket Age", "Checks service ticket age"),
                ("KERB-004", "Encryption Types", "Verifies encryption algorithms")
            },
            ["Group Policy"] = new()
            {
                ("GRP-001", "Domain Admins Membership", "Checks Domain Admins group size"),
                ("GRP-002", "Enterprise Admins", "Checks Enterprise Admins membership"),
                ("GRP-003", "Schema Admins", "Checks Schema Admins membership"),
                ("GRP-004", "Administrators Group", "Checks local Administrators"),
                ("GRP-005", "Privileged Group Nesting", "Detects nested privileges")
            },
            ["LDAP Security"] = new()
            {
                ("LDAP-001", "LDAP Signing", "Verifies LDAP signing requirement"),
                ("LDAP-002", "Channel Binding", "Checks LDAP channel binding"),
                ("LDAP-003", "Anonymous Access", "Verifies anonymous access disabled"),
                ("LDAP-004", "LDAPS Certificate", "Checks LDAPS certificate validity")
            },
            ["Audit Policy"] = new()
            {
                ("AUD-001", "Account Logon Auditing", "Checks logon event auditing"),
                ("AUD-002", "Account Management", "Verifies account change auditing"),
                ("AUD-003", "Directory Service", "Checks DS access auditing"),
                ("AUD-004", "Privilege Use", "Verifies privilege use auditing")
            },
            ["Trust Relationships"] = new()
            {
                ("TRUST-001", "Forest Trusts", "Reviews forest trust relationships"),
                ("TRUST-002", "External Trusts", "Checks external trust relationships"),
                ("TRUST-003", "Authentication Level", "Verifies trust authentication"),
                ("TRUST-004", "SID Filtering", "Checks SID filtering status")
            },
            ["Service Accounts"] = new()
            {
                ("SVC-001", "Password Expiry", "Checks service account password expiry"),
                ("SVC-002", "Privileges", "Reviews service account privileges"),
                ("SVC-003", "Managed Accounts", "Checks gMSA usage"),
                ("SVC-004", "Logon Rights", "Verifies logon rights")
            }
        };

        foreach (var category in checks)
        {
            Console.WriteLine($"{category.Key}:");
            foreach (var check in category.Value)
            {
                Console.WriteLine($"  {check.Id}  {check.Name,-35} {check.Description}");
            }
            Console.WriteLine();
        }

        Console.WriteLine(new string('─', 70));
        Console.WriteLine($"Total Checks: {checks.Values.Sum(c => c.Count)}");
        Console.WriteLine();
    }

    private static AuditOptions? ParseArguments(string[] args)
    {
        var options = new AuditOptions();
        
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "-d":
                case "--domain":
                    if (i + 1 < args.Length)
                    {
                        options.TargetDomain = args[++i];
                    }
                    break;

                case "-dc":
                case "--dc":
                    if (i + 1 < args.Length)
                    {
                        options.DomainController = args[++i];
                    }
                    break;

                case "-u":
                case "--username":
                    if (i + 1 < args.Length)
                    {
                        options.Username = args[++i];
                    }
                    break;

                case "-p":
                case "--password":
                    if (i + 1 < args.Length)
                    {
                        options.Password = args[++i];
                    }
                    break;

                case "--categories":
                    if (i + 1 < args.Length)
                    {
                        var categories = args[++i].Split(',');
                        foreach (var cat in categories)
                        {
                            if (Enum.TryParse<CheckCategory>(cat.Trim(), true, out var parsed))
                            {
                                options.CategoriesToCheck.Add(parsed);
                            }
                        }
                    }
                    break;

                case "--no-password-policy":
                    options.CheckPasswordPolicy = false;
                    break;

                case "--no-account-policy":
                    options.CheckAccountPolicy = false;
                    break;

                case "--no-kerberos":
                    options.CheckKerberos = false;
                    break;

                case "--no-group-policy":
                    options.CheckGroupPolicy = false;
                    break;

                case "--no-ldap-security":
                    options.CheckLdapSecurity = false;
                    break;

                case "--no-audit-policy":
                    options.CheckAuditPolicy = false;
                    break;

                case "--no-trust":
                    options.CheckTrustRelationships = false;
                    break;

                case "--no-service-accounts":
                    options.CheckServiceAccounts = false;
                    break;

                case "-f":
                case "--format":
                    if (i + 1 < args.Length)
                    {
                        options.OutputFormat = args[++i];
                    }
                    break;

                case "-o":
                case "--output":
                    if (i + 1 < args.Length)
                    {
                        options.OutputFile = args[++i];
                    }
                    break;

                case "-v":
                case "--verbose":
                    options.Verbose = true;
                    break;

                case "--debug":
                    options.Verbose = true;
                    break;

                case "--list-checks":
                case "-h":
                case "--help":
                case "--version":
                    return options;
            }
        }

        if (string.IsNullOrEmpty(options.TargetDomain))
        {
            options.TargetDomain = Environment.UserDomainName;
            Console.WriteLine($"No domain specified, using current domain: {options.TargetDomain}");
        }

        return options;
    }

    private static void DisplaySummary(AuditResult result)
    {
        Console.WriteLine(new string('─', 64));
        Console.WriteLine("AUDIT SUMMARY");
        Console.WriteLine(new string('─', 64));

        var complianceColor = result.CompliancePercentage >= 80 ? ConsoleColor.Green :
                              result.CompliancePercentage >= 50 ? ConsoleColor.Yellow :
                              ConsoleColor.Red;

        Console.ForegroundColor = complianceColor;
        Console.WriteLine($"Compliance Rate: {result.CompliancePercentage:F1}%");
        Console.ResetColor();

        Console.WriteLine($"Total Checks: {result.TotalChecks}");
        Console.WriteLine($"Passed: {result.CompliantChecks}");
        Console.WriteLine($"Failed: {result.NonCompliantChecks}");

        if (result.NonCompliantChecks > 0)
        {
            Console.WriteLine();
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine("⚠ Security issues detected. Review findings above.");
            Console.ResetColor();
        }
        else
        {
            Console.WriteLine();
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("✓ All security checks passed!");
            Console.ResetColor();
        }
    }
}
