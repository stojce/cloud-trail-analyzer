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

// Parser handles parsing CloudTrail log files
type Parser struct {
	logFile string
}

// NewParser creates a new parser instance
func NewParser(logFile string) *Parser {
	return &Parser{logFile: logFile}
}

// ParseEvents reads and parses CloudTrail events from the log file
func (p *Parser) ParseEvents() ([]models.Event, error) {
	file, err := os.Open(p.logFile)
	if err != nil {
		return nil, fmt.Errorf("failed to open log file %s: %w", p.logFile, err)
	}
	defer file.Close()

	decoder := json.NewDecoder(file)
	var events []models.Event

	for {
		var rawEvent map[string]interface{}
		err := decoder.Decode(&rawEvent)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("failed to decode event: %w", err)
		}

		event, err := parseRawEvent(rawEvent)
		if err != nil {
			return nil, fmt.Errorf("failed to parse raw event: %w", err)
		}

		events = append(events, *event)
	}

	return events, nil
}

// FilterEventsByTime filters events based on time range
func (p *Parser) FilterEventsByTime(events []models.Event, startTime, endTime time.Time) []models.Event {
	var filtered []models.Event
	for _, event := range events {
		if event.EventTime.After(startTime) && event.EventTime.Before(endTime) {
			filtered = append(filtered, event)
		}
	}
	return filtered
}

// FilterEventsByEventType filters events by event type
func (p *Parser) FilterEventsByEventType(events []models.Event, eventTypes []string) []models.Event {
	typeMap := make(map[string]bool)
	for _, t := range eventTypes {
		typeMap[t] = true
	}

	var filtered []models.Event
	for _, event := range events {
		if typeMap[event.EventName] {
			filtered = append(filtered, event)
		}
	}
	return filtered
}

// parseRawEvent converts raw CloudTrail event to models.Event
func parseRawEvent(rawEvent map[string]interface{}) (*models.Event, error) {
	jsonBytes, err := json.Marshal(rawEvent)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal raw event: %w", err)
	}

	var cloudTrailEvent cloudtrail.Event
	err = json.Unmarshal(jsonBytes, &cloudTrailEvent)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal to CloudTrail event: %w", err)
	}

	eventTime, _ := cloudTrailEvent.EventTime.MarshalText()
	timeParsed, err := time.Parse(time.RFC3339, string(eventTime))
	if err != nil {
		return nil, fmt.Errorf("failed to parse event time: %w", err)
	}

	return &models.Event{
		EventId:          aws.StringValue(cloudTrailEvent.EventId),
		EventName:        aws.StringValue(cloudTrailEvent.EventName),
		EventTime:        timeParsed,
		EventSource:      aws.StringValue(cloudTrailEvent.EventSource),
		Username:         aws.StringValue(cloudTrailEvent.Username),
		SourceIPAddress:  aws.StringValue(cloudTrailEvent.SourceIpAddress),
		Resources:        extractResourceNames(cloudTrailEvent.Resources),
		Region:           aws.StringValue(cloudTrailEvent.Region),
		RequestParameters: cloudTrailEvent.RequestParameters,
	}, nil
}

// extractResourceNames extracts names from resources
func extractResourceNames(resources []*cloudtrail.Resource) []string {
	var names []string
	for _, resource := range resources {
		if resource.ResourceName != nil {
			names = append(names, *resource.ResourceName)
		}
	}
	return names
}