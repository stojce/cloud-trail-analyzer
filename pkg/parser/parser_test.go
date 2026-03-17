package parser

import (
	"encoding/json"
	"strings"
	"testing"

	"cloud-trail-analyzer/pkg/models"
)

func TestParseCloudTrailStream(t *testing.T) {
	validLog := `[
		{
			"eventVersion":"1.05",
			"userIdentity":{
				"type":"IAMUser",
				"principalId":"AIDACKCEVSQ6C2EXAMPLE",
				"arn":"arn:aws:iam::123456789012:user/ExampleUser",
				"accountId":"123456789012",
				"accessKeyId":"AKIAIOSFODNN7EXAMPLE",
				"userName":"ExampleUser",
				"sessionContext":null
			},
			"eventTime":"2023-01-01T12:00:00Z",
			"eventSource":"s3.amazonaws.com",
			"eventName":"ListBuckets",
			"awsRegion":"us-east-1",
			"sourceIPAddress":"192.0.2.0",
			"userAgent":"aws-cli/1.18.15 Python/3.8.5 Linux/4.14.193-149.317.amzn2.x86_64 botocore/1.19.15",
			"requestParameters":{},
			"responseElements":null,
			"additionalEventData":null,
			"requestID":"c0d7e8b7-7f8a-4e7c-bf4b-3b5d6e8f7a0c",
			"eventID":"a1b2c3d4-e5f6-7890-abcd-ef1234567890",
			"readOnly":true,
			"eventType":"AwsApiCall",
			"recipientAccountId":"123456789012"
		}
	]`

	reader := strings.NewReader(validLog)
	events, err := ParseCloudTrailStream(reader)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(events) != 1 {
		t.Errorf("expected 1 event, got %d", len(events))
	}

	event := events[0]
	if event.EventName != "ListBuckets" {
		t.Errorf("expected eventName 'ListBuckets', got '%s'", event.EventName)
	}

	if event.EventSource != "s3.amazonaws.com" {
		t.Errorf("expected eventSource 's3.amazonaws.com', got '%s'", event.EventSource)
	}
}

func TestParseCloudTrailStreamInvalidJSON(t *testing.T) {
	invalidLog := `[{"invalid": json}]`

	reader := strings.NewReader(invalidLog)
	_, err := ParseCloudTrailStream(reader)
	if err == nil {
		t.Error("expected error for invalid JSON, got nil")
	}
}

func TestParseCloudTrailStreamMissingRequiredFields(t *testing.T) {
	missingEventNameLog := `[{"eventTime":"2023-01-01T12:00:00Z","eventSource":"s3.amazonaws.com"}]`

	reader := strings.NewReader(missingEventNameLog)
	_, err := ParseCloudTrailStream(reader)
	if err == nil {
		t.Error("expected error for missing required fields, got nil")
	}
}

func TestParseRawEvent(t *testing.T) {
	rawEvent := `{
		"eventVersion":"1.05",
		"eventTime":"2023-01-01T12:00:00Z",
		"eventSource":"s3.amazonaws.com",
		"eventName":"ListBuckets",
		"userIdentity": {
			"type": "IAMUser",
			"userName": "test-user"
		}
	}`

	event, err := parseRawEvent(json.RawMessage(rawEvent))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if event.EventName != "ListBuckets" {
		t.Errorf("expected eventName 'ListBuckets', got '%s'", event.EventName)
	}

	if event.UserName != "test-user" {
		t.Errorf("expected userName 'test-user', got '%s'", event.UserName)
	}
}
