package main

import (
	"fmt"
	"net/http"
	"sync"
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

type CodeRecord struct {
	LoginToken string    `json:"login_token"`
	ExpireTime time.Time `json:"expire_time"` // ТЗ: +1 минута
}

type User struct {
	Email         string   `bson:"email"`
	Username      string   `bson:"username"`
	Roles         []string `bson:"roles"`
	RefreshTokens []string `bson:"refresh_tokens"`
}

var (
	states = make(map[string]AuthState)
	codes  = make(map[string]CodeRecord)
	mutex  sync.Mutex
)

func main() {
	http.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "Authorization Server OK")
	})

	fmt.Println("Starting on :8080...")
	http.ListenAndServe(":8080", nil)
}
