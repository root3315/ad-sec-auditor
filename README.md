# Active Directory Security Auditor

A comprehensive C# tool for auditing Active Directory security configurations and identifying potential vulnerabilities in domain environments.

## Features

- **Password Policy Auditing** - Checks minimum length, complexity, history, and expiration settings
- **Account Policy Auditing** - Validates lockout thresholds, guest account status, and admin account naming
- **Kerberos Configuration** - Reviews ticket lifetimes, encryption types, and security settings
- **Group Policy Analysis** - Examines privileged group memberships and nesting
- **LDAP Security** - Verifies signing requirements, channel binding, and certificate validity
- **Audit Policy Review** - Checks logging configuration for security events
- **Trust Relationship Analysis** - Evaluates forest and external trust configurations
- **Service Account Assessment** - Reviews service account privileges and password policies

## Requirements

- .NET 8.0 SDK or later
- Windows environment with Active Directory access (for live audits)
- Domain user account with read permissions on AD objects

## Installation

### Build from Source

```bash
# Clone or navigate to the project directory
cd ad-sec-auditor

# Restore dependencies
dotnet restore

# Build the project
dotnet build --configuration Release

# Run tests (optional)
dotnet test
```

### Publish as Single Executable

```bash
dotnet publish -c Release -r win-x64 --self-contained -p:PublishSingleFile=true
```

The executable will be available in `bin/Release/net8.0/win-x64/publish/`.

## Usage

### Basic Usage

```bash
# Run with default settings (audits current domain)
ad-sec-auditor

# Audit a specific domain
ad-sec-auditor --domain contoso.com

# Specify domain controller
ad-sec-auditor -d contoso.com -dc dc01.contoso.com
```

### Output Formats

```bash
# Console output (default)
ad-sec-auditor -d contoso.com

# JSON format
ad-sec-auditor -d contoso.com -f json -o report.json

# CSV format
ad-sec-auditor -d contoso.com -f csv -o report.csv

# Markdown format
ad-sec-auditor -d contoso.com -f markdown -o report.md
```

### Selective Auditing

```bash
# Run only specific categories
ad-sec-auditor --categories password,account,kerberos

# Skip specific categories
ad-sec-auditor --no-service-accounts --no-trust

# Verbose output
ad-sec-auditor -v
```

### Authentication

```bash
# Use specific credentials
ad-sec-auditor -d contoso.com -u administrator -p SecurePassword123
```

> **Note:** For security, consider using environment variables or secure credential storage instead of command-line passwords.

## Command Line Options

| Option | Short | Description |
|--------|-------|-------------|
| `--domain` | `-d` | Target domain to audit |
| `--dc` | `-dc` | Domain controller to connect to |
| `--username` | `-u` | Username for authentication |
| `--password` | `-p` | Password for authentication |
| `--categories` | | Comma-separated list of categories |
| `--no-password-policy` | | Skip password policy checks |
| `--no-account-policy` | | Skip account policy checks |
| `--no-kerberos` | | Skip Kerberos checks |
| `--no-group-policy` | | Skip group policy checks |
| `--no-ldap-security` | | Skip LDAP security checks |
| `--no-audit-policy` | | Skip audit policy checks |
| `--no-trust` | | Skip trust relationship checks |
| `--no-service-accounts` | | Skip service account checks |
| `--format` | `-f` | Output format (console/json/csv/markdown) |
| `--output` | `-o` | Output file path |
| `--verbose` | `-v` | Enable verbose output |
| `--list-checks` | | List all available security checks |
| `--help` | `-h` | Show help message |
| `--version` | | Show version information |

## Security Checks

### Password Policy (PWD)
- **PWD-001** - Minimum Password Length
- **PWD-002** - Password Complexity Requirements
- **PWD-003** - Enforce Password History
- **PWD-004** - Maximum Password Age
- **PWD-005** - Reversible Encryption Storage

### Account Policy (ACC)
- **ACC-001** - Account Lockout Threshold
- **ACC-002** - Account Lockout Duration
- **ACC-003** - Reset Account Lockout Counter
- **ACC-004** - Guest Account Status
- **ACC-005** - Administrator Account Rename

### Kerberos (KERB)
- **KERB-001** - Maximum Ticket Lifetime
- **KERB-002** - Maximum Renewable Lifetime
- **KERB-003** - Maximum Service Ticket Age
- **KERB-004** - Kerberos Encryption Types

### Group Policy (GRP)
- **GRP-001** - Domain Admins Group Membership
- **GRP-002** - Enterprise Admins Group Membership
- **GRP-003** - Schema Admins Group Membership
- **GRP-004** - Administrators Group Membership
- **GRP-005** - Privileged Group Nesting

### LDAP Security (LDAP)
- **LDAP-001** - LDAP Signing Requirement
- **LDAP-002** - LDAP Channel Binding
- **LDAP-003** - Anonymous LDAP Access
- **LDAP-004** - LDAPS Certificate Status

### Audit Policy (AUD)
- **AUD-001** - Account Logon Auditing
- **AUD-002** - Account Management Auditing
- **AUD-003** - Directory Service Auditing
- **AUD-004** - Privilege Use Auditing

### Trust Relationships (TRUST)
- **TRUST-001** - Forest Trust Relationships
- **TRUST-002** - External Trust Relationships
- **TRUST-003** - Trust Authentication Level
- **TRUST-004** - SID Filtering on Trusts

### Service Accounts (SVC)
- **SVC-001** - Service Account Password Expiry
- **SVC-002** - Service Account Privileges
- **SVC-003** - Managed Service Accounts Usage
- **SVC-004** - Service Account Logon Rights

## How It Works

1. **Connection** - The tool connects to the specified domain controller using the provided credentials or current user context.

2. **Discovery** - It queries Active Directory for relevant configuration objects including:
   - Default Domain Policy
   - Domain Controllers OU
   - Built-in security groups
   - Trust relationships
   - Service accounts

3. **Analysis** - Each security check compares current settings against security best practices and compliance benchmarks.

4. **Reporting** - Findings are categorized by severity (Critical, High, Medium, Low, Informational) and presented with remediation recommendations.

## Severity Levels

| Level | Description | Response Time |
|-------|-------------|---------------|
| Critical | Immediate security risk | Immediate action required |
| High | Significant vulnerability | Within 24-48 hours |
| Medium | Moderate risk | Within 7 days |
| Low | Minor concern | Within 30 days |
| Informational | Best practice recommendation | As resources allow |

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | All checks passed (compliant) |
| 1 | Security issues found (non-compliant) |
| 2 | Error during execution |

## Example Output

```
╔═══════════════════════════════════════════════════════════╗
║     Active Directory Security Auditor                     ║
╚═══════════════════════════════════════════════════════════╝

Domain: contoso.com
Audit Start: 2024-01-15 10:30:00 UTC
Duration: 2.45 seconds

────────────────────────────────────────────────────────────
SUMMARY
────────────────────────────────────────────────────────────

  Total Checks:        32
  Compliant:           28
  Non-Compliant:       4
  Compliance Rate:     87.5%

  Findings by Severity:
    🔴 Critical         0
    🟠 High             2
    🟡 Medium           1
    🔵 Low              1
    ⚪ Informational    28
```

## Project Structure

```
ad-sec-auditor/
├── ad-sec-auditor.csproj    # Main project file
├── Program.cs               # Entry point and CLI
├── Models/
│   └── SecurityFinding.cs   # Data models
├── Services/
│   ├── AdAuditorService.cs  # Core audit logic
│   └── ReportGenerator.cs   # Report generation
├── tests/
│   ├── ad-sec-auditor.Tests.csproj
│   └── AuditorServiceTests.cs
└── README.md
```

## Running Tests

```bash
# Run all tests
dotnet test

# Run with coverage
dotnet test --collect:"XPlat Code Coverage"

# Run specific test class
dotnet test --filter "FullyQualifiedName~AuditorServiceTests"
```

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Run tests to ensure nothing is broken
5. Submit a pull request

## License

This project is provided as-is for security auditing purposes.

## Disclaimer

This tool is designed for security auditing of Active Directory environments. Ensure you have proper authorization before running audits on production systems. The tool performs read-only operations but should still be tested in a non-production environment first.
