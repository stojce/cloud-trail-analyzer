package parser

import (
	"os"
	"testing"
	"time"

	"cloud-trail-analyzer/pkg/models"
)

func TestParseFile(t *testing.T) {
	// Create a temporary CloudTrail log file
	tmpFile, err := os.CreateTemp("", "cloudtrail_*.json")
	if err != nil {
		t.Fatalf("Failed to create temp file: %v", err)
	}
	defer os.Remove(tmpFile.Name())
	defer tmpFile.Close()

	testData := `[
	{
		"eventVersion": "1.05",
		"userIdentity": {
			"type": "IAMUser",
			"principalId": "AIDACKCEVSQ6C2EXAMPLE",
			"arn": "arn:aws:iam::123456789012:user/Alice",
			"accountId": "123456789012",
			"accessKeyId": "AKIAIOSFODNN7EXAMPLE",
			"userName": "Alice",
			"sessionContext": {
				"attributes": {
					"mfaAuthenticated": "true",
					"creationDate": "2014-05-21T00:50:07Z"
				}
			}
		},
		"eventTime": "2023-01-15T10:30:00Z",
		"eventSource": "s3.amazonaws.com",
		"eventName": "PutBucketAcl",
		"awsRegion": "us-east-1",
		"sourceIPAddress": "192.0.2.0",
		"userAgent": "aws-cli/1.16.162 Python/3.7.3 Linux/4.14.128-112.105.amzn2.x86_64 exec-env/AWS_ECS_EC2 botocore/v1.12.152",
		"requestParameters": {
			"bucketName": "example-bucket",
			"AccessControlPolicy": {
				"Owner": {
					"ID": "75aa57f09ea0a9ca1c67c90f33b2da2f1a1e26d3176c85c34358878c1178bc2f"
				},
				"AccessControlList": [
					{
						"Grantee": {
							"type": "CanonicalUser",
							"displayName": "CustomersName@amazon.com",
							"ID": "75aa57f09ea0a9ca1c67c90f33b2da2f1a1e26d3176c85c34358878c1178bc2f"
						},
						"Permission": "FULL_CONTROL"
					}
				]
			}
		},
		"responseElements": null,
		"additionalEventData": {
			"x-amz-id-2": "Uuag1LuByRx9e6j5Onimru9pO4ZVKnJ2QznmrQGd9b4qhVLWbvbN2PdR64KeSJSSIYVyvx2aPDQ=",
			"x-amz-request-id": "656C766971B554C3"
		},
		"requestID": "656C766971B554C3",
		"eventID": "85ee755a-fba9-4fe3-bbd9-14ab26c2807f",
		"eventType": "AwsApiCall",
		"recipientAccountId": "123456789012",
		"vpcEndpointId": "vpce-1a2b3c4d"
	}
]`

	_, err = tmpFile.WriteString(testData)
	if err != nil {
		t.Fatalf("Failed to write test data: %v", err)
	}
	tmpFile.Close()

	parser := NewCloudTrailParser(tmpFile.Name())
	events, err := parser.ParseFile()
	if err != nil {
		t.Fatalf("ParseFile failed: %v", err)
	}

	if len(events) != 1 {
		t.Errorf("Expected 1 event, got %d", len(events))
	}

	event := events[0]
	if event.EventName != "PutBucketAcl" {
		t.Errorf("Expected eventName 'PutBucketAcl', got '%s'", event.EventName)
	}

	expectedTime, _ := time.Parse(time.RFC3339, "2023-01-15T10:30:00Z")
	if !event.EventTime.Equal(expectedTime) {
		t.Errorf("Expected eventTime %v, got %v", expectedTime, event.EventTime)
	}

	if event.Username != "Alice" {
		t.Errorf("Expected username 'Alice', got '%s'", event.Username)
	}

	if event.SourceIPAddress != "192.0.2.0" {
		t.Errorf("Expected sourceIPAddress '192.0.2.0', got '%s'", event.SourceIPAddress)
	}
}

func TestParseFileInvalidFormat(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "invalid_*.json")
	if err != nil {
		t.Fatalf("Failed to create temp file: %v", err)
	}
	defer os.Remove(tmpFile.Name())
	defer tmpFile.Close()

	// Invalid JSON format - not an array
	testData := `{"invalid": "format"}`

	_, err = tmpFile.WriteString(testData)
	if err != nil {
		t.Fatalf("Failed to write test data: %v", err)
	}
	tmpFile.Close()

	parser := NewCloudTrailParser(tmpFile.Name())
	_, err = parser.ParseFile()
	if err == nil {
		t.Error("Expected error when parsing invalid format, got none")
	}
}

func TestParseFileMissingRequiredFields(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "missing_fields_*.json")
	if err != nil {
		t.Fatalf("Failed to create temp file: %v", err)
	}
	defer os.Remove(tmpFile.Name())
	defer tmpFile.Close()

	// Event without required eventName field
	testData := `[{"eventTime": "2023-01-15T10:30:00Z"}]`

	_, err = tmpFile.WriteString(testData)
	if err != nil {
		t.Fatalf("Failed to write test data: %v", err)
	}
	tmpFile.Close()

	parser := NewCloudTrailParser(tmpFile.Name())
	_, err = parser.ParseFile()
	if err == nil {
		t.Error("Expected error when parsing missing required fields, got none")
	}
}

func TestGetStringValue(t *testing.T) {
	m := map[string]interface{}{
		"existingKey": "value",
		"numberKey":   123,
	}

	result := getStringValue(m, "existingKey")
	if result != "value" {
		t.Errorf("Expected 'value', got '%s'", result)
	}

	result = getStringValue(m, "nonExistingKey")
	if result != "" {
		t.Errorf("Expected empty string for non-existing key, got '%s'", result)
	}

	result = getStringValue(m, "numberKey")
	if result != "" {
		t.Errorf("Expected empty string for non-string value, got '%s'", result)
	}
}