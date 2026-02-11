package parser

import (
	"bytes"
	"encoding/json"
	"testing"

	"cloud-trail-analyzer/pkg/models"
)

func TestNewParser(t *testing.T) {
	tests := []struct {
		name        string
		errorLog    interface{}
		shouldPanic bool
	}{
		{"nil error log", nil, false},
		{"custom error log", &bytes.Buffer{}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var writer interface{ }
			if tt.errorLog != nil {
				writer = tt.errorLog
			}
			parser := NewParser(writer.(interface{ Write([]byte) (int, error) }))
			if parser == nil {
				t.Error("expected non-nil parser")
			}
		})
	}
}

func TestParseLogFile(t *testing.T) {
	// Create a temporary test file with valid JSON
	validJSON := `[
	{
		"eventVersion": "1.05",
		"userIdentity": {
			"type": "IAMUser",
			"principalId": "AIDACKCEVSQ6C2EXAMPLE",
			"arn": "arn:aws:iam::123456789012:user/ExampleUser",
			"accountId": "123456789012",
			"accessKeyId": "AKIAIOSFODNN7EXAMPLE",
			"userName": "ExampleUser"
		},
		"eventTime": "2014-03-22T01:00:00Z",
		"eventSource": "iam.amazonaws.com",
		"eventName": "CreateBucket",
		"sourceIPAddress": "192.0.2.0",
		"userAgent": "aws-cli/1.3.2 Python/2.7.5 Windows/7",
		"requestParameters": {},
		"responseElements": null,
		"additionalEventData": {},
		"requestID": "00000000-0000-0000-0000-000000000000",
		"eventID": "00000000-0000-0000-0000-000000000000",
		"eventType": "AwsApiCall",
		"recipientAccountId": "123456789012"
	}
]`

	tempFile := createTempFile(t, validJSON)
	defer tempFile.Close()

	errorBuffer := &bytes.Buffer{}
	parser := NewParser(errorBuffer)

	events, err := parser.ParseLogFile(tempFile.Name())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}

	// Verify the parsed event matches expectations
	expectedEvent := models.CloudTrailEvent{
		EventVersion: "1.05",
		UserIdentity: models.UserIdentity{
			Type:        "IAMUser",
			PrincipalId: "AIDACKCEVSQ6C2EXAMPLE",
			Arn:         "arn:aws:iam::123456789012:user/ExampleUser",
			AccountId:   "123456789012",
			AccessKeyId: "AKIAIOSFODNN7EXAMPLE",
			UserName:    "ExampleUser",
		},
		EventTime:       mustParseTime("2014-03-22T01:00:00Z"),
		EventSource:     "iam.amazonaws.com",
		EventName:       "CreateBucket",
		SourceIPAddress: "192.0.2.0",
		UserAgent:       "aws-cli/1.3.2 Python/2.7.5 Windows/7",
	}

	actual := events[0]
	if actual.EventVersion != expectedEvent.EventVersion {
		t.Errorf("expected EventVersion %s, got %s", expectedEvent.EventVersion, actual.EventVersion)
	}

	if actual.EventName != expectedEvent.EventName {
		t.Errorf("expected EventName %s, got %s", expectedEvent.EventName, actual.EventName)
	}

	if actual.EventSource != expectedEvent.EventSource {
		t.Errorf("expected EventSource %s, got %s", expectedEvent.EventSource, actual.EventSource)
	}

	if actual.SourceIPAddress != expectedEvent.SourceIPAddress {
		t.Errorf("expected SourceIPAddress %s, got %s", expectedEvent.SourceIPAddress, actual.SourceIPAddress)
	}

	if actual.UserAgent != expectedEvent.UserAgent {
		t.Errorf("expected UserAgent %s, got %s", expectedEvent.UserAgent, actual.UserAgent)
	}

	// Verify no errors were logged
	if errorBuffer.Len() > 0 {
		t.Errorf("unexpected error log output: %s", errorBuffer.String())
	}
}

func TestParseLogFileInvalidJSON(t *testing.T) {
	invalidJSON := `[{
	"eventVersion": "1.05",
	"userIdentity": {
		"type": "IAMUser",
	}`

	tempFile := createTempFile(t, invalidJSON)
	defer tempFile.Close()

	errorBuffer := &bytes.Buffer{}
	parser := NewParser(errorBuffer)

	events, err := parser.ParseLogFile(tempFile.Name())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Expect 0 valid events due to malformed JSON
	if len(events) != 0 {
		t.Fatalf("expected 0 events, got %d", len(events))
	}

	// Verify that an error was logged
	if errorBuffer.Len() == 0 {
		t.Error("expected error log output")
	}
}

func TestParseLogFileNonArray(t *testing.T) {
	nonArrayJSON := `{"eventVersion": "1.05"}`

	tempFile := createTempFile(t, nonArrayJSON)
	defer tempFile.Close()

	errorBuffer := &bytes.Buffer{}
	parser := NewParser(errorBuffer)

	events, err := parser.ParseLogFile(tempFile.Name())
	if err == nil {
		t.Fatal("expected error for non-array JSON")
	}

	// Verify that we get an error for non-array JSON
	if len(events) != 0 {
		t.Fatalf("expected 0 events, got %d", len(events))
	}
}

func createTempFile(t *testing.T, content string) *os.File {
	tempFile, err := os.CreateTemp("", "test_parser_*.json")
	if err != nil {
		t.Fatal(err)
	}
	_, err = tempFile.Write([]byte(content))
	if err != nil {
		t.Fatal(err)
	}
	return tempFile
}

func mustParseTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

import (
	"os"
	"time"
)