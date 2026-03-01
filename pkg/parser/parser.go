package parser

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"cloud-trail-analyzer/pkg/models"
)

// CloudTrailParser handles parsing of CloudTrail log files
type CloudTrailParser struct {
	path string
}

// NewCloudTrailParser creates a new parser instance
func NewCloudTrailParser(path string) *CloudTrailParser {
	return &CloudTrailParser{path: path}
}

// ParseFile reads and parses a CloudTrail log file
func (p *CloudTrailParser) ParseFile() ([]models.CloudTrailEvent, error) {
	file, err := os.Open(p.path)
	if err != nil {
		return nil, fmt.Errorf("failed to open file %s: %w", p.path, err)
	}
	defer file.Close()

	decoder := json.NewDecoder(file)

	// Read opening bracket
	token, err := decoder.Token()
	if err != nil {
		return nil, fmt.Errorf("failed to read token from %s: %w", p.path, err)
	}

	arrayToken, ok := token.(json.Delim)
	if !ok || arrayToken != '[' {
		return nil, fmt.Errorf("expected array at start of %s, got %v", p.path, token)
	}

	var events []models.CloudTrailEvent
	for decoder.More() {
		event, err := p.parseSingleEvent(decoder)
		if err != nil {
			return nil, fmt.Errorf("failed to parse event in %s: %w", p.path, err)
		}
		if event != nil {
			events = append(events, *event)
		}
	}

	return events, nil
}

// parseSingleEvent parses a single CloudTrail event from the decoder
func (p *CloudTrailParser) parseSingleEvent(decoder *json.Decoder) (*models.CloudTrailEvent, error) {
	var rawEvent map[string]interface{}
	err := decoder.Decode(&rawEvent)
	if err != nil {
		if err == io.EOF {
			return nil, nil
		}
		return nil, err
	}

	event := &models.CloudTrailEvent{
		EventTime:      parseEventTime(rawEvent["eventTime"]),
		EventName:      getStringValue(rawEvent, "eventName"),
		EventSource:    getStringValue(rawEvent, "eventSource"),
		Username:       getStringValue(rawEvent, "userName"),
		UserIdentity:   rawEvent["userIdentity"],
		Resources:      rawEvent["resources"],
		SourceIPAddress: getStringValue(rawEvent, "sourceIPAddress"),
		UserAgent:      getStringValue(rawEvent, "userAgent"),
		EventType:      getStringValue(rawEvent, "eventType"),
		ServiceName:    getStringValue(rawEvent, "serviceEventDetails"),
		Region:         getStringValue(rawEvent, "awsRegion"),
	}

	// Validate required fields
	if event.EventName == "" {
		return nil, fmt.Errorf("missing required field: eventName")
	}
	if event.EventTime.IsZero() {
		return nil, fmt.Errorf("invalid event time")
	}

	return event, nil
}

// getStringValue safely extracts string values from interface maps
func getStringValue(m map[string]interface{}, key string) string {
	if val, exists := m[key]; exists {
		if str, ok := val.(string); ok {
			return str
		}
	}
	return ""
}

// parseEventTime parses the event time string into a time.Time
func parseEventTime(timeIface interface{}) time.Time {
	if timeStr, ok := timeIface.(string); ok && timeStr != "" {
		if t, err := time.Parse(time.RFC3339, timeStr); err == nil {
			return t
		}
	}
	return time.Time{}
}