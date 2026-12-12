package web

// Nav carries what the layout needs to know about the current visitor.
type Nav struct {
	LoggedIn bool
	Email    string
}

// (a CSRFToken field is added in lesson 6 — NOT now)
