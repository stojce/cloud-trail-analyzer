package parser

import (
	"testing"
	"time"

	"cloud-trail-analyzer/pkg/models"
)

func TestNewParser(t *testing.T) {
	parser := NewParser("test-log.json")
	if parser.logFile != "test-log.json" {
		t.Errorf("Expected logFile to be test-log.json, got %s", parser.logFile)
	}
}

func TestFilterEventsByTime(t *testing.T) {
	parser := NewParser("")
	startTime := time.Date(2022, 1, 1, 0, 0, 0, 0, time.UTC)
	endTime := time.Date(2022, 1, 2, 0, 0, 0, 0, time.UTC)

	events := []models.Event{
		{
			EventTime: time.Date(2022, 1, 1, 5, 0, 0, 0, time.UTC),
		},
		{
			EventTime: time.Date(2022, 1, 3, 5, 0, 0, 0, time.UTC),
		},
		{
			EventTime: time.Date(2021, 12, 31, 5, 0, 0, 0, time.UTC),
		},
	}

	filtered := parser.FilterEventsByTime(events, startTime, endTime)
	if len(filtered) != 1 {
		t.Errorf("Expected 1 event after filtering, got %d", len(filtered))
	}
}

func TestFilterEventsByEventType(t *testing.T) {
	parser := NewParser("")
	eventTypes := []string{"ConsoleLogin", "AssumeRole"}
	events := []models.Event{
		{
			EventName: "ConsoleLogin",
		},
		{
			EventName: "DeleteBucket",
		},
		{
			EventName: "AssumeRole",
		},
	}

	filtered := parser.FilterEventsByEventType(events, eventTypes)
	if len(filtered) != 2 {
		t.Errorf("Expected 2 events after filtering, got %d", len(filtered))
	}
}