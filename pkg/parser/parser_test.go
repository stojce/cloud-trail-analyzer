package parser

import (
	"encoding/json"
	"testing"
	"time"
)

func TestParseEvents(t *testing.T) {
	testData := `[
		{
			"eventTime": "2023-05-15T10:30:00Z",
			"eventName": "ConsoleLogin",
			"eventSource": "signin.amazonaws.com",
			"username": "test-user",
			"sourceIPAddress": "192.168.1.1",
			"userAgent": "Mozilla/5.0",
			"eventType": "AwsConsoleSignIn",
			"eventVersion": "1.06",
			"awsRegion": "us-east-1"
		},
		{
			"eventTime": "2023-05-15T11:45:00Z",
			"eventName": "AssumeRole",
			"eventSource": "sts.amazonaws.com",
			"username": "admin",
			"sourceIPAddress": "192.168.1.2",
			"userAgent": "AWS-internal",
			"eventType": "AwsApiCall",
			"eventVersion": "1.08",
			"awsRegion": "us-west-2"
		}
	]`

	events, err := ParseEvents([]byte(testData))
	if err != nil {
		t.Fatalf("Failed to parse events: %v", err)
	}

	if len(events) != 2 {
		t.Errorf("Expected 2 events, got %d", len(events))
	}

	expectedTimes := []string{"2023-05-15T10:30:00Z", "2023-05-15T11:45:00Z"}
	expectedNames := []string{"ConsoleLogin", "AssumeRole"}
	expectedUsers := []string{"test-user", "admin"}

	for i, expectedTime := range expectedTimes {
		expected, _ := time.Parse(time.RFC3339, expectedTime)
		if !events[i].EventTime.Equal(expected) {
			t.Errorf("Event %d: Expected time %s, got %s", i, expectedTime, events[i].EventTime.Format(time.RFC3339))
		}
		if events[i].EventName != expectedNames[i] {
			t.Errorf("Event %d: Expected name %s, got %s", i, expectedNames[i], events[i].EventName)
		}
		if events[i].Username != expectedUsers[i] {
			t.Errorf("Event %d: Expected username %s, got %s", i, expectedUsers[i], events[i].Username)
		}
	}
}

func TestFilterEventsByName(t *testing.T) {
	testEvents := []CloudTrailEvent{
		{EventName: "ConsoleLogin", AwsRegion: "us-east-1"},
		{EventName: "AssumeRole", AwsRegion: "us-west-2"},
		{EventName: "ConsoleLogin", AwsRegion: "eu-west-1"},
	}

	filter := EventFilter{
		EventName: []string{"ConsoleLogin"},
	}

	filtered := FilterEvents(testEvents, filter)
	if len(filtered) != 2 {
		t.Errorf("Expected 2 events after filtering by name, got %d", len(filtered))
	}

	for _, event := range filtered {
		if event.EventName != "ConsoleLogin" {
			t.Errorf("Expected all events to have name 'ConsoleLogin', got %s", event.EventName)
		}
	}
}

func TestFilterEventsByTimeRange(t *testing.T) {
	startTime, _ := time.Parse(time.RFC3339, "2023-05-15T10:00:00Z")
	endTime, _ := time.Parse(time.RFC3339, "2023-05-15T12:00:00Z")

	testEvents := []CloudTrailEvent{
		{EventName: "ConsoleLogin", EventTime: time.Now().Add(-1 * time.Hour)}, // Before start
		{EventName: "AssumeRole", EventTime: startTime.Add(30 * time.Minute)},  // Within range
		{EventName: "CreateUser", EventTime: endTime.Add(1 * time.Hour)},       // After end
	}

	filter := EventFilter{
		StartTime: &startTime,
		EndTime:   &endTime,
	}

	filtered := FilterEvents(testEvents, filter)
	if len(filtered) != 1 {
		t.Errorf("Expected 1 event after filtering by time range, got %d", len(filtered))
	}
	if filtered[0].EventName != "AssumeRole" {
		t.Errorf("Expected 'AssumeRole' event within time range, got %s", filtered[0].EventName)
	}
}
