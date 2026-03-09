package parser

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"testing"
	"github.com/stretchr/testify/assert"
)

func TestParseLog(t *testing.T) {
	logger := slog.Default()
	parser := NewParser(logger)

	// Sample CloudTrail log data
	data := `{"Records":[{"eventVersion":"1.05","userIdentity":{"type":"IAMUser","principalId":"AIDACKCEVSQ6C2EXAMPLE","arn":"arn:aws:iam::123456789012:user/ExampleUser","accountId":"123456789012","accessKeyId":"AKIAIOSFODNN7EXAMPLE","userName":"ExampleUser"},"eventTime":"2023-01-01T12:00:00Z","eventSource":"s3.amazonaws.com","eventName":"ListBuckets","sourceIPAddress":"192.0.2.0","resources":[],"eventType":"AwsApiCall","recipientAccountId":"123456789012"},{"eventVersion":"1.05","userIdentity":{"type":"IAMUser","principalId":"AIDACKCEVSQ6C2EXAMPLE","arn":"arn:aws:iam::123456789012:user/ExampleUser","accountId":"123456789012","accessKeyId":"AKIAIOSFODNN7EXAMPLE","userName":"ExampleUser"},"eventTime":"2023-01-01T12:01:00Z","eventSource":"ec2.amazonaws.com","eventName":"DescribeInstances","sourceIPAddress":"192.0.2.0","resources":[],"eventType":"AwsApiCall","recipientAccountId":"123456789012"}]}`

	reader := bytes.NewReader([]byte(data))
	events, err := parser.ParseLog(reader)
	assert.NoError(t, err)
	assert.Len(t, events, 2)
	assert.Equal(t, "ListBuckets", events[0].EventName)
	assert.Equal(t, "DescribeInstances", events[1].EventName)
}

func TestParseLogWithError(t *testing.T) {
	logger := slog.Default()
	parser := NewParser(logger)

	// Invalid JSON data
	data := `{"Records":[{"eventVersion":"1.05"}}]}` // Malformed JSON

	reader := bytes.NewReader([]byte(data))
	events, err := parser.ParseLog(reader)
	assert.Error(t, err)
	assert.Nil(t, events)
}

func TestParseBytes(t *testing.T) {
	logger := slog.Default()
	parser := NewParser(logger)

	// Sample CloudTrail log data
	data := []byte(`{"Records":[{"eventVersion":"1.05","userIdentity":{"type":"IAMUser","principalId":"AIDACKCEVSQ6C2EXAMPLE","arn":"arn:aws:iam::123456789012:user/ExampleUser","accountId":"123456789012","accessKeyId":"AKIAIOSFODNN7EXAMPLE","userName":"ExampleUser"},"eventTime":"2023-01-01T12:00:00Z","eventSource":"s3.amazonaws.com","eventName":"ListBuckets","sourceIPAddress":"192.0.2.0","resources":[],"eventType":"AwsApiCall","recipientAccountId":"123456789012"}]}`)

	events, err := parser.ParseBytes(data)
	assert.NoError(t, err)
	assert.Len(t, events, 1)
	assert.Equal(t, "ListBuckets", events[0].EventName)
}