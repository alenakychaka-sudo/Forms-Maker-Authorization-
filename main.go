package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/joho/godotenv"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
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
	db     *mongo.Collection // Ссылка на коллекцию пользователей
)

func main() {
	// Загружаем настройки из .env файла
	if err := godotenv.Load(); err != nil {
		log.Println("Не найден файл .env, берем переменные из окружения")
	}

	// Подключаемся к MongoDB
	client, err := mongo.Connect(context.TODO(), options.Client().ApplyURI(os.Getenv("MONGO_URI")))
	if err != nil {
		log.Fatal("Ошибка подключения к Mongo:", err)
	}
	db = client.Database("auth_db").Collection("users")

	go cleanupExpired()

	http.HandleFunc("/auth/request", handleRequest)   // Шаг 1: Начало входа
	http.HandleFunc("/callback", handleCallback)      // Шаг 2: Ответ от GitHub/Yandex
	http.HandleFunc("/auth/code", handleCodeExchange) // Вход по коду (для клиентов)
	http.HandleFunc("/auth/status", handleStatus)     // Проверка статуса (для фронтенда)

	fmt.Println("Starting on :8080...")
	http.ListenAndServe(":8080", nil)
}

func handleRequest(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "Нужен метод POST", 405)
		return
	}
	provider := r.FormValue("provider")
	token := r.FormValue("login_token")

	if provider == "" || token == "" {
		http.Error(w, "Нет параметров provider или login_token", 400)
		return
	}
	// Сохраняем "State" (токен входа) со статусом "не получен"
	mutex.Lock()
	states[token] = AuthState{
		Status:     "не получен",
		ExpireTime: time.Now().Add(5 * time.Minute),
		Provider:   provider,
	}
	mutex.Unlock()
	if provider == "code" {
		// Компонент Code Authentication генерирует код (5-6 цифр)
		rng := rand.New(rand.NewSource(time.Now().UnixNano()))
		newCode := fmt.Sprintf("%d", rng.Intn(900000)+10000) // Генерирует от 100000 до 999999

		mutex.Lock()
		codes[newCode] = CodeRecord{LoginToken: token, ExpireTime: time.Now().Add(1 * time.Minute)}
		mutex.Unlock()

		// Отправляем код клиенту (чтобы он показал его пользователю)
		json.NewEncoder(w).Encode(map[string]string{"code": newCode})
		return
	}
	authURL := ""
	switch provider {
	case "github":
		// client_id берем из настроек, state = наш токен входа
		authURL = fmt.Sprintf("https://github.com/login/oauth/authorize?client_id=%s&scope=user:email&state=%s", os.Getenv("GITHUB_ID"), token)
	case "yandex":
		authURL = fmt.Sprintf("https://oauth.yandex.ru/authorize?response_type=code&client_id=%s&state=%s", os.Getenv("YANDEX_ID"), token)
	default:
		http.Error(w, "Неизвестный провайдер (только github, yandex, code)", 400)
		return
	}

	// Отправляем ссылку клиенту
	json.NewEncoder(w).Encode(map[string]string{"auth_url": authURL})
}

// handleCallback принимает ответ от GitHub/Yandex.
// ТЗ: Если ошибка -> статус "отказано". Если код -> меняем на токены.
func handleCallback(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	if state == "" {
		sendErrorPage(w, "Ошибка: Нет параметра state")
		return
	}

	mutex.Lock()
	s, ok := states[state]
	mutex.Unlock()

	if !ok {
		sendErrorPage(w, "Сессия не найдена или истекла")
		return
	}

	if time.Now().After(s.ExpireTime) {
		mutex.Lock()
		delete(states, state)
		mutex.Unlock()
		sendErrorPage(w, "Сессия истекла")
		return
	}

	errParam := r.URL.Query().Get("error")
	if errParam != "" {
		updateStateStatus(state, "в доступе отказано")
		sendErrorPage(w, "Вы отказали в доступе.")
		return
	}

	code := r.URL.Query().Get("code")
	if code == "" {
		sendErrorPage(w, "Не пришел код авторизации")
		return
	}

	// 1. Меняем код на токен доступа провайдера
	providerToken, err := exchangeProviderCode(s.Provider, code)
	if err != nil {
		sendErrorPage(w, "Ошибка обмена кода у провайдера: "+err.Error())
		return
	}

	// 2. Получаем почту пользователя
	email, err := fetchProviderEmail(s.Provider, providerToken)
	if err != nil || email == "" {
		sendErrorPage(w, "Не удалось узнать ваш Email")
		return
	}

	// 3. Финализируем (ищем в БД, создаем токены, обновляем статус)
	finalizeUserAuthorization(state, email)

	// 4. Показываем страницу успеха
	sendSuccessPage(w)
}

func handleCodeExchange(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "POST", 405)
		return
	}

	inputCode := r.FormValue("code")
	refreshToken := r.FormValue("refresh_token")

	mutex.Lock()
	codeRecord, ok := codes[inputCode]
	mutex.Unlock()

	// Проверка 1: Есть ли код и не устарел ли он
	if !ok || time.Now().After(codeRecord.ExpireTime) {
		// ТЗ: Code Auth присылает ошибку
		http.Error(w, "Код не найден или устарел", 400)
		return
	}
	claims := jwt.MapClaims{}
	token, err := jwt.ParseWithClaims(refreshToken, claims, func(t *jwt.Token) (interface{}, error) {
		return []byte(os.Getenv("JWT_SECRET")), nil
	})

	if err != nil || !token.Valid {
		http.Error(w, "Токен недействителен (ошибка подписи)", 401)
		return
	}

	email, ok := claims["email"].(string)
	if !ok {
		http.Error(w, "В токене нет почты", 401)
		return
	}
	var user User
	filter := bson.M{
		"email":          email,
		"refresh_tokens": refreshToken, // Ищем конкретно этот токен в массиве
	}
	err = db.FindOne(context.TODO(), filter).Decode(&user)
	if err != nil {
		http.Error(w, "Токен отозван или пользователь не найден", 403)
		return
	}
	finalizeUserAuthorization(codeRecord.LoginToken, email)
	mutex.Lock()
	delete(codes, inputCode)
	mutex.Unlock()
	fmt.Fprint(w, "ok")
}

func finalizeUserAuthorization(stateKey, email string) {
	var user User
	// Ищем пользователя
	err := db.FindOne(context.TODO(), bson.M{"email": email}).Decode(&user)
	if err != nil {
		uniqueName := fmt.Sprintf("Аноним_%d", time.Now().UnixNano())
		user = User{
			Email:         email,
			Username:      uniqueName,
			Roles:         []string{"Студент"},
			RefreshTokens: []string{},
		}
		_, err := db.InsertOne(context.TODO(), user)
		if err != nil {
			log.Println("Ошибка создания пользователя:", err)
			return
		}
	}
	perms := getPermissions(user.Roles)
	atClaims := jwt.MapClaims{
		"perms": perms,
		"email": email,
		"exp":   time.Now().Add(1 * time.Minute).Unix(),
	}

	at := jwt.NewWithClaims(jwt.SigningMethodHS256, atClaims)
	atStr, _ := at.SignedString([]byte(os.Getenv("JWT_SECRET")))

	rtClaims := jwt.MapClaims{
		"email": email,
		"exp":   time.Now().Add(7 * 24 * time.Hour).Unix(),
	}
	rt := jwt.NewWithClaims(jwt.SigningMethodHS256, rtClaims)
	rtStr, _ := rt.SignedString([]byte(os.Getenv("JWT_SECRET")))

	db.UpdateOne(context.TODO(), bson.M{"email": email}, bson.M{"$push": bson.M{"refresh_tokens": rtStr}})

	mutex.Lock()
	if s, ok := states[stateKey]; ok {
		s.Status = "доступ предоставлен"
		s.AccessToken = atStr
		s.RefreshToken = rtStr
		s.Email = email
		states[stateKey] = s
	}
	mutex.Unlock()
}

func getPermissions(roles []string) []string {
	perms := []string{}
	for _, role := range roles {
		if role == "Студент" {
			perms = append(perms, "read:profile", "read:courses", "submit:assignments")
		}
	}
	return perms
}

func updateStateStatus(state, status string) {
	mutex.Lock()
	if s, ok := states[state]; ok {
		s.Status = status
		states[state] = s
	}
	mutex.Unlock()
}

func exchangeProviderCode(provider, code string) (string, error) {
	targetURL := ""
	data := url.Values{}

	if provider == "github" {
		targetURL = "https://github.com/login/oauth/access_token"
		data.Set("client_id", os.Getenv("GITHUB_ID"))
		data.Set("client_secret", os.Getenv("GITHUB_SECRET"))
		data.Set("code", code)
	} else {
		targetURL = "https://oauth.yandex.ru/token"
		data.Set("grant_type", "authorization_code")
		data.Set("code", code)
		data.Set("client_id", os.Getenv("YANDEX_ID"))
		data.Set("client_secret", os.Getenv("YANDEX_SECRET"))
	}
	req, _ := http.NewRequest("POST", targetURL, strings.NewReader(data.Encode()))
	req.Header.Set("Accept", "application/json") // Просим JSON
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	var res map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return "", err
	}

	// Проверяем, не пришла ли ошибка внутри JSON (бывает 200 OK, но error="bad_code")
	if errMsg, ok := res["error"]; ok {
		return "", fmt.Errorf("provider error: %v", errMsg)
	}

	// Безопасное извлечение токена
	token, ok := res["access_token"].(string)
	if !ok {
		return "", fmt.Errorf("no access_token in response")
	}
	return token, nil
}

func fetchProviderEmail(provider, token string) (string, error) {
	if provider == "github" {
		// 1. Пробуем получить публичный email
		req, _ := http.NewRequest("GET", "https://api.github.com/user", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, _ := http.DefaultClient.Do(req)

		var user map[string]interface{}
		json.NewDecoder(resp.Body).Decode(&user)
		resp.Body.Close()

		if email, ok := user["email"].(string); ok && email != "" {
			return email, nil
		}

		// 2. Если публичного нет, запрашиваем список email-ов (scope user:email)
		req2, _ := http.NewRequest("GET", "https://api.github.com/user/emails", nil)
		req2.Header.Set("Authorization", "Bearer "+token)
		resp2, err := http.DefaultClient.Do(req2)
		if err != nil {
			return "", err
		}
		defer resp2.Body.Close()

		var emails []interface{}
		json.NewDecoder(resp2.Body).Decode(&emails)

		for _, e := range emails {
			emailData := e.(map[string]interface{})
			// Ищем primary email
			if primary, ok := emailData["primary"].(bool); ok && primary {
				return emailData["email"].(string), nil
			}
		}
		return "", fmt.Errorf("email not found")
	}

	// Yandex
	req, _ := http.NewRequest("GET", "https://login.yandex.ru/info?format=json", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	var res map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&res)

	if email, ok := res["default_email"].(string); ok {
		return email, nil
	}
	return "", fmt.Errorf("email not found")
}

func handleStatus(w http.ResponseWriter, r *http.Request) {
	state := r.FormValue("state")
	mutex.Lock()
	s, ok := states[state]
	mutex.Unlock()

	if !ok {
		// Возвращаем пустую структуру или ошибку, если сессия истекла
		json.NewEncoder(w).Encode(map[string]string{"status": "not_found"})
		return
	}
	json.NewEncoder(w).Encode(s)
}

func sendErrorPage(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `<div style="text-align:center; font-family:sans-serif; margin-top:50px;">
    <h1 style="color:red;">Ошибка авторизации</h1><p>%s</p><a href="/">Вернуться</a></div>`, msg)
}

func sendSuccessPage(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, `<div style="text-align:center; font-family:sans-serif; margin-top:50px;">
    <h1 style="color:green;">Успешно!</h1><p>Вы вошли в систему. Вернитесь в приложение.</p><script>window.close();</script></div>`)
}

// cleanupExpired удаляет просроченные записи раз в минуту
func cleanupExpired() {
	for {
		time.Sleep(1 * time.Minute)
		now := time.Now()

		mutex.Lock()
		// Чистим сессии авторизации
		for k, s := range states {
			if now.After(s.ExpireTime) {
				delete(states, k)
			}
		}
		// Чистим коды подтверждения
		for k, c := range codes {
			if now.After(c.ExpireTime) {
				delete(codes, k)
			}
		}
		mutex.Unlock()
	}
}
