package sampleproject

// Go file with exported functions and a deliberate secret

import "fmt"

// apiToken is a deliberate secret for testing
var apiToken = "go-secret-token-abcdef1234567890"

// Greet returns a greeting for the given name.
func Greet(name string) string {
	return fmt.Sprintf("Hello, %s!", name)
}

// Calculator is an exported type.
type Calculator struct {
	Value int
}

// Add adds n to the calculator's value.
func (c *Calculator) Add(n int) int {
	c.Value += n
	return c.Value
}

// Config holds the application configuration.
// password=super_secret_go_config
type Config struct {
	Host     string
	Port     int
	Username string
	Password string // password=this_should_be_detected
}
