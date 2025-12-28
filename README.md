# CloudTrail Analyzer

A CLI tool for analyzing AWS CloudTrail logs and generating security insights. Helps developers and security teams quickly identify suspicious activities, access patterns, and potential security issues in their AWS environments.

## Installation

```bash
go install github.com/yourusername/cloud-trail-analyzer@latest
```

Or clone and build locally:

```bash
git clone https://github.com/yourusername/cloud-trail-analyzer.git
cd cloud-trail-analyzer
go mod download
go build -o cloud-trail-analyzer
```

## Usage

```bash
# Analyze CloudTrail log files
cloud-trail-analyzer analyze --log-file path/to/cloudtrail.json

# Generate security report from directory of logs
cloud-trail-analyzer report --log-dir /path/to/logs --output report.txt

# Visualize access patterns
cloud-trail-analyzer visualize --log-file path/to/cloudtrail.json
```

## Features

- Parse and filter CloudTrail logs
- Generate security event reports
- Visualize access patterns and anomalies

## Contributing

PRs welcome! For major changes, please open an issue first to discuss what you would like to change.