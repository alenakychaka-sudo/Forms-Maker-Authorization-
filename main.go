package main

import (
	"fmt"
	"net/http"
	"time"
)

type AuthState struct {
	Status       string    `json:"status"`
	ExpireTime   time.Time `json:"expire_time"`
	AccessToken  string    `json:"access_token,omitempty"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	Email        string    `json:"email,omitempty"`
	Provider     string    `json:"provider"`
}

func main() {
	http.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "Authorization Server OK")
	})

	fmt.Println("Starting on :8080...")
	http.ListenAndServe(":8080", nil)
}
