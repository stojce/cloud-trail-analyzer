package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/aws/cloud-trail-analyzer/pkg/parser"
	"github.com/aws/cloud-trail-analyzer/pkg/reporter"
	"github.com/aws/cloud-trail-analyzer/pkg/visualizer"
)

var (
	inputFile = flag.String("input", "", "Path to CloudTrail log file")
	outputDir = flag.String("output", "./reports", "Directory to save reports")
	format    = flag.String("format", "text", "Output format (text, json)")
	analyze   = flag.Bool("analyze", false, "Run full analysis including visualization")
)

func main() {
	flag.Parse()

	if *inputFile == "" {
		fmt.Println("Error: input file is required")
		flag.Usage()
		os.Exit(1)
	}

	parserInstance := parser.New()
	events, err := parserInstance.ParseFile(*inputFile)
	if err != nil {
		fmt.Printf("Error parsing file: %v\n", err)
		os.Exit(1)
	}

	if *analyze {
		// Run full analysis
		visualizerInstance := visualizer.New(events)
		
		// Print access patterns to stdout
		if err := visualizerInstance.GenerateAccessPatterns(os.Stdout); err != nil {
			fmt.Printf("Error generating access patterns: %v\n", err)
			os.Exit(1)
		}
		
		if err := visualizerInstance.GenerateTimeline(os.Stdout); err != nil {
			fmt.Printf("Error generating timeline: %v\n", err)
			os.Exit(1)
		}
	} else {
		// Just run basic reporting
		reporterInstance := reporter.New(events)
		report, err := reporterInstance.GenerateSecurityReport()
		if err != nil {
			fmt.Printf("Error generating report: %v\n", err)
			os.Exit(1)
		}
		
		if *format == "json" {
			fmt.Println(report.ToJSON())
		} else {
			fmt.Println(report.ToText())
		}
	}
}
