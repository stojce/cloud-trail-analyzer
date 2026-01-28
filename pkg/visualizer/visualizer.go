package visualizer

import (
	"fmt"
	"io"\t
	"sort"
	"time"
	
	"github.com/aws/cloud-trail-analyzer/pkg/models"
)

// Visualizer handles the generation of access pattern visualizations
type Visualizer struct {
	events []models.CloudTrailEvent
}

// New creates a new Visualizer instance
func New(events []models.CloudTrailEvent) *Visualizer {
	return &Visualizer{
		events: events,
	}
}

// GenerateAccessPatterns creates a summary of access patterns by user and service
func (v *Visualizer) GenerateAccessPatterns(w io.Writer) error {
	userActivity := make(map[string]int)
	serviceUsage := make(map[string]int)
	regionUsage := make(map[string]int)
	
	for _, event := range v.events {
		if event.UserIdentity != nil {
			userKey := getUserIdentifier(event.UserIdentity)
			userActivity[userKey]++
		}
		
		serviceUsage[event.EventSource]++
		regionUsage[event.AwsRegion]++
	}
	
	// Sort users by activity count
	users := make([]string, 0, len(userActivity))
	for user := range userActivity {
		users = append(users, user)
	}
	sort.Slice(users, func(i, j int) bool {
		return userActivity[users[i]] > userActivity[users[j]]
	})
	
	// Sort services by usage count
	services := make([]string, 0, len(serviceUsage))
	for service := range serviceUsage {
		services = append(services, service)
	}
	sort.Slice(services, func(i, j int) bool {
		return serviceUsage[services[i]] > serviceUsage[services[j]]
	})
	
	fmt.Fprintf(w, "\n=== Top Users by Activity ===\n")
	for i, user := range users[:min(len(users), 10)] {
		fmt.Fprintf(w, "%d. %s: %d events\n", i+1, user, userActivity[user])
	}
	
	fmt.Fprintf(w, "\n=== Top Services by Usage ===\n")
	for i, service := range services[:min(len(services), 10)] {
		fmt.Fprintf(w, "%d. %s: %d events\n", i+1, service, serviceUsage[service])
	}
	
	fmt.Fprintf(w, "\n=== Regional Distribution ===\n")
	for region, count := range regionUsage {
		fmt.Fprintf(w, "%s: %d events\n", region, count)
	}
	
	return nil
}

// GenerateTimeline creates a timeline visualization of events
func (v *Visualizer) GenerateTimeline(w io.Writer) error {
	// Group events by hour
	byHour := make(map[time.Time]int)
	
	for _, event := range v.events {
		if !event.EventTime.IsZero() {
			hour := time.Date(
				event.EventTime.Year(),
				event.EventTime.Month(),
				event.EventTime.Day(),
				event.EventTime.Hour(),
				0, 0, 0, event.EventTime.Location())
			byHour[hour]++
		}
	}
	
	// Create sorted list of hours
	hours := make([]time.Time, 0, len(byHour))
	for hour := range byHour {
		hours = append(hours, hour)
	}
	sort.Slice(hours, func(i, j int) bool {
		return hours[i].Before(hours[j])
	})
	
	fmt.Fprintf(w, "\n=== Event Timeline (Top 20 Hours) ===\n")
	for i, hour := range hours {
		if i >= 20 {
			break
		}
		fmt.Fprintf(w, "%s: %d events\n", hour.Format("2006-01-02 15:04"), byHour[hour])
	}
	
	return nil
}

// GetUserIdentifier returns a string identifier for a user identity
func getUserIdentifier(identity *models.UserIdentity) string {
	if identity.Type == "AssumedRole" && identity.SessionContext != nil {
		return fmt.Sprintf("%s/%s", identity.Type, identity.SessionContext.Attributes.PrincipalArn)
	}
	if identity.UserName != "" {
		return identity.UserName
	}
	if identity.AccessKeyId != "" {
		return identity.AccessKeyId
	}
	if identity.Arn != "" {
		return identity.Arn
	}
	return "unknown"
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}