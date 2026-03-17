package parser

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/aws/aws-sdk-go/service/cloudtrail"
	"cloud-trail-analyzer/pkg/models"
)

// ParseCloudTrailLog parses a CloudTrail log file and returns events
func ParseCloudTrailLog(filePath string) ([]models.Event, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to open file %s: %w", filePath, err)
	}
	defer file.Close()

	decoder := json.NewDecoder(file)
	var events []models.Event

	// Expect array at root
	token, err := decoder.Token()
	if err != nil {
		return nil, fmt.Errorf("failed to read first token: %w", err)
	}

	if delim, ok := token.(json.Delim); !ok || delim != '[' {
		return nil, fmt.Errorf("expected array at root level")
	}

	for decoder.More() {
		var rawEvent json.RawMessage
		if err := decoder.Decode(&rawEvent); err != nil {
			return nil, fmt.Errorf("failed to decode event: %w", err)
		}

		event, err := parseRawEvent(rawEvent)
		if err != nil {
			continue // Skip invalid events
		}

		events = append(events, *event)
	}

	return events, nil
}

// ParseCloudTrailStream reads CloudTrail events from an io.Reader
func ParseCloudTrailStream(reader io.Reader) ([]models.Event, error) {
	decoder := json.NewDecoder(reader)
	var events []models.Event

	// Expect array at root
	token, err := decoder.Token()
	if err != nil {
		return nil, fmt.Errorf("failed to read first token: %w", err)
	}

	if delim, ok := token.(json.Delim); !ok || delim != '[' {
		return nil, fmt.Errorf("expected array at root level")
	}

	for decoder.More() {
		var rawEvent json.RawMessage
		if err := decoder.Decode(&rawEvent); err != nil {
			return nil, fmt.Errorf("failed to decode event: %w", err)
		}

		event, err := parseRawEvent(rawEvent)
		if err != nil {
			continue // Skip invalid events
		}

		events = append(events, *event)
	}

	return events, nil
}

// parseRawEvent converts raw JSON to Event model with validation
func parseRawEvent(raw json.RawMessage) (*models.Event, error) {
	var event cloudtrail.Event
	if err := json.Unmarshal(raw, &event); err != nil {
		return nil, fmt.Errorf("invalid event format: %w", err)
	}

	// Validate required fields
	if event.EventTime == nil {
		return nil, fmt.Errorf("event missing required field: EventTime")
	}

	if event.EventName == nil || *event.EventName == "" {
		return nil, fmt.Errorf("event missing required field: EventName")
	}

	if event.EventSource == nil || *event.EventSource == "" {
		return nil, fmt.Errorf("event missing required field: EventSource")
	}

	return models.FromCloudTrailEvent(&event), nil
}
