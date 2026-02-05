package parser

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/aws/aws-sdk-go/service/cloudtrail"
	"cloud-trail-analyzer/pkg/models"
)

// Parser handles parsing of CloudTrail log files
type Parser struct {
	logFile string
}

// NewParser creates a new instance of Parser
func NewParser(logFile string) *Parser {
	return &Parser{logFile: logFile}
}

// Parse reads and parses CloudTrail logs from the specified file
func (p *Parser) Parse() ([]models.Event, error) {
	file, err := os.Open(p.logFile)
	if err != nil {
		return nil, fmt.Errorf("failed to open log file %s: %w", p.logFile, err)
	}
	defer file.Close()

	decoder := json.NewDecoder(file)
	var events []models.Event

	// Read opening bracket of array
	token, err := decoder.Token()
	if err != nil {
		return nil, fmt.Errorf("failed to read opening token: %w", err)
	}
	if delim, ok := token.(json.Delim); !ok || delim != '[' {
		return nil, fmt.Errorf("expected opening bracket, got: %v", token)
	}

	for decoder.More() {
		var rawEvent json.RawMessage
		err := decoder.Decode(&rawEvent)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("failed to decode event: %w", err)
		}

		event, err := p.parseEvent(rawEvent)
		if err != nil {
			continue // Skip invalid events but continue processing
		}

		events = append(events, *event)
	}

	return events, nil
}

// parseEvent converts raw JSON into Event model
func (p *Parser) parseEvent(rawEvent json.RawMessage) (*models.Event, error) {
	var parsed map[string]interface{}
	err := json.Unmarshal(rawEvent, &parsed)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal event: %w", err)
	}

	event := &models.Event{
		EventTime:      parseTime(parsed["eventTime"])
		EventName:      getStringValue(parsed["eventName"]),
		EventSource:    getStringValue(parsed["eventSource"]),
		Username:       getStringValue(parsed["username"]),
		SourceIP:       getStringValue(parsed["sourceIPAddress"]),
		UserAgent:      getStringValue(parsed["userAgent"]),
		Resources:      getResources(parsed["resources"]),
		ErrorCode:      getStringValue(parsed["errorCode"]),
		ErrorMessage:   getStringValue(parsed["errorMessage"]),
		EventType:      getStringValue(parsed["eventType"]),
		AWSRegion:      getStringValue(parsed["awsRegion"]),
		ServiceName:    getStringValue(parsed["serviceEventDetails"]),
	}

	return event, nil
}

// getStringValue safely extracts string value from interface
func getStringValue(v interface{}) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

// getResources extracts resource information
func getResources(v interface{}) []string {
	if resources, ok := v.([]interface{}); ok {
		var result []string
		for _, res := range resources {
			if resourceMap, ok := res.(map[string]interface{}); ok {
				if arn, exists := resourceMap["ARN"]; exists {
					if arnStr, isString := arn.(string); isString {
						result = append(result, arnStr)
					}
				}
			}
		}
		return result
	}
	return []string{}
}

// parseTime parses time from string in RFC3339 format
func parseTime(v interface{}) time.Time {
	if s, ok := v.(string); ok {
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			return t
		}
	}
	return time.Time{}
}
