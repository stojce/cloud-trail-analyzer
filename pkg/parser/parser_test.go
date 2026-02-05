package parser

import (
	"os"
	"testing"
	"time"

	"cloud-trail-analyzer/pkg/models"
)

func TestParser_Parse(t *testing.T) {
	// Create temporary test file
	tmpfile, err := os.CreateTemp("", "test-cloudtrail-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmpfile.Name())
	defer tmpfile.Close()

	// Write sample CloudTrail data
	data := `[
  {
    "eventTime": "2023-05-15T10:30:45Z",
    "eventName": "ConsoleLogin",
    "eventSource": "signin.amazonaws.com",
    "username": "testuser@example.com",
    "sourceIPAddress": "192.168.1.100",
    "userAgent": "Mozilla/5.0",
    "resources": [],
    "eventType": "AwsConsoleSignIn",
    "awsRegion": "us-east-1"
  },
  {
    "eventTime": "2023-05-15T11:00:30Z",
    "eventName": "AssumeRole",
    "eventSource": "sts.amazonaws.com",
    "username": "arn:aws:iam::123456789012:user/test-user",
    "sourceIPAddress": "203.0.113.10",
    "userAgent": "aws-cli/2.0.0",
    "resources": [
      {
        "ARN": "arn:aws:iam::123456789012:role/TestRole"
      }
    ],
    "eventType": "AwsApiCall",
    "awsRegion": "us-west-2"
  }
]`

	if _, err := tmpfile.WriteString(data); err != nil {
		t.Fatal(err)
	}

	// Test successful parsing
	parser := NewParser(tmpfile.Name())
	events, err := parser.Parse()
	if err != nil {
		t.Fatalf("Failed to parse events: %v", err)
	}

	if len(events) != 2 {
		t.Errorf("Expected 2 events, got %d", len(events))
	}

	// Check first event
	firstEvent := events[0]
	expectedTime, _ := time.Parse(time.RFC3339, "2023-05-15T10:30:45Z")
	if firstEvent.EventTime != expectedTime {
		t.Errorf("Expected event time %v, got %v", expectedTime, firstEvent.EventTime)
	}
	if firstEvent.EventName != "ConsoleLogin" {
		t.Errorf("Expected event name 'ConsoleLogin', got %s", firstEvent.EventName)
	}
	if firstEvent.Username != "testuser@example.com" {
		t.Errorf("Expected username 'testuser@example.com', got %s", firstEvent.Username)
	}

	// Check second event has resources
	secondEvent := events[1]
	if len(secondEvent.Resources) != 1 {
		t.Errorf("Expected 1 resource, got %d", len(secondEvent.Resources))
	}
	if secondEvent.Resources[0] != "arn:aws:iam::123456789012:role/TestRole" {
		t.Errorf("Expected resource ARN 'arn:aws:iam::123456789012:role/TestRole', got %s", secondEvent.Resources[0])
	}
}

func TestParser_ParseInvalidFile(t *testing.T) {
	parser := NewParser("non-existent-file.json")
	events, err := parser.Parse()
	if err == nil {
		t.Error("Expected error when parsing non-existent file")
	}
	if events != nil {
		t.Error("Expected nil events when file doesn't exist")
	}
}

func TestParser_ParseMalformedJSON(t *testing.T) {
	// Create temporary test file
	tmpfile, err := os.CreateTemp("", "test-malformed-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmpfile.Name())
	defer tmpfile.Close()

	// Write malformed CloudTrail data
	malformedData := `[{"invalid": json]` // Invalid JSON
	if _, err := tmpfile.WriteString(malformedData); err != nil {
		t.Fatal(err)
	}

	parser := NewParser(tmpfile.Name())
	events, err := parser.Parse()
	if err == nil {
		t.Error("Expected error when parsing malformed JSON")
	}
	if events != nil {
		t.Error("Expected nil events when JSON is malformed")
	}
}
