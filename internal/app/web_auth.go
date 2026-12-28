// auth.go — 认证与鉴权：登录限速、会话中间件、CSRF/同源校验、GitHub OAuth、2FA
//
// 由原单文件 main.go（AppVersion v3.3.6）按职责拆分而来，
// 代码逻辑、执行顺序与对外行为完全未改动（同一 package main）。

package app

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/boombuler/barcode"
	"github.com/boombuler/barcode/qr"
	"github.com/pquerna/otp/totp"
	"html/template"
	"image/png"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

// sessionTTL 会话有效期：30 天。配合登出服务端吊销与定期过期清理。
const sessionTTL = 30 * 24 * time.Hour

// oauthStateTTL OAuth state 的存活窗口，覆盖一次正常授权跳转所需时间。
const oauthStateTTL = 10 * time.Minute

func checkLoginRateLimit(ip string) bool {
	if t, ok := blockUntil.Load(ip); ok {
		if time.Now().Before(t.(time.Time)) {
			return false
		}
		blockUntil.Delete(ip)
		loginAttempts.Delete(ip)
	}
	return true
}

func recordLoginFail(ip string) {
	v, _ := loginAttempts.LoadOrStore(ip, new(int64))
	count := atomic.AddInt64(v.(*int64), 1)
	if count >= 5 {
		blockUntil.Store(ip, time.Now().Add(15*time.Minute))
	}
}

func authMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		setup := config.IsSetup
		mu.Unlock()
		if !setup {
			http.Redirect(w, r, "/setup", http.StatusSeeOther)
			return
		}
		c, err := r.Cookie("sid")
		if err != nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		mu.Lock()
		exp, ok := sessions[c.Value]
		mu.Unlock()
		if !ok || time.Now().After(exp) {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		// CSRF 防护：仅对"状态变更"请求校验 Origin/Referer 与本机 Host 一致。
		// 写操作（POST/PUT/DELETE）与通过 GET 触发变更的端点都需校验；
		// 只读 GET（仪表盘、下载等）放行，避免从书签/外链点入被误拦。
		if isStateChanging(r) && !isSameOrigin(r) {
			http.Error(w, "跨站请求已被拒绝", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

// isStateChanging 判断请求是否会修改服务端状态。POST/PUT/DELETE 视为变更；
// 另外这几个通过 GET 触发写操作的端点也需走 CSRF 校验。
func isStateChanging(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return true
	}
	switch r.URL.Path {
	case "/toggle", "/delete", "/reset_traffic", "/delete_agent", "/gen_agent_token", "/logout":
		return true
	}
	return false
}

// isSameOrigin 判断请求是否来自面板自身。Origin/Referer 缺失时放行
// （依赖 SameSite=Lax cookie 抵御跨站子资源/表单），存在时必须与本机 Host 匹配。
func isSameOrigin(r *http.Request) bool {
	raw := r.Header.Get("Origin")
	if raw == "" {
		raw = r.Header.Get("Referer")
	}
	if raw == "" {
		return true
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return equalHost(u.Host, r.Host)
}

// equalHost 比较两个 host[:port] 的主机名部分是否相同（忽略端口与大小写）。
func equalHost(a, b string) bool {
	ha, _, _ := net.SplitHostPort(a)
	hb, _, _ := net.SplitHostPort(b)
	if ha == "" {
		ha = a
	}
	if hb == "" {
		hb = b
	}
	return strings.EqualFold(ha, hb)
}

// tokenMatches 常数时间比较初始化令牌，避免按字节比较带来的时序侧信道。
func tokenMatches(got, want string) bool {
	if want == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func handleSetup(w http.ResponseWriter, r *http.Request) {
	mu.Lock()
	alreadySetup := config.IsSetup
	tk := setupToken
	mu.Unlock()

	if alreadySetup {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	// 本机访问免令牌（便于通过 SSH 隧道或控制台直接初始化）；
	// 远程访问必须携带启动日志里打印的一次性令牌，否则任何人都能在
	// 部署窗口期抢先注册管理员——而面板权限等同于全网节点的 root 执行权。
	needToken := !isLoopbackRequest(r)

	if r.Method == "POST" {
		renderErr := func(msg string) {
			addSystemLog(getClientIP(r), "初始化失败", msg)
			t, _ := template.New("s").Parse(setupHtml)
			t.Execute(w, map[string]interface{}{"NeedToken": needToken, "Error": msg})
		}
		if needToken && !tokenMatches(r.FormValue("setup_token"), tk) {
			renderErr("初始化令牌不正确，请查看服务端启动日志")
			return
		}
		username := strings.TrimSpace(r.FormValue("username"))
		if username == "" {
			renderErr("管理员用户名不能为空")
			return
		}
		if len(username) > 64 {
			renderErr("管理员用户名过长（最多 64 个字符）")
			return
		}

		mu.Lock()
		config.WebUser = username
		pwdHash, err := hashPasswordBcrypt(r.FormValue("password"))
		if err != nil {
			mu.Unlock()
			http.Error(w, "口令处理失败", http.StatusInternalServerError)
			return
		}
		config.WebPass = pwdHash
		config.AgentToken = generateUUID()
		if config.AgentTokens == nil {
			config.AgentTokens = make(map[string]string)
		}
		config.IsSetup = true
		setupToken = "" // 初始化完成后令牌立即作废
		saveSettingsNoLock()
		mu.Unlock()
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	t, _ := template.New("s").Parse(setupHtml)
	t.Execute(w, map[string]interface{}{"NeedToken": needToken, "Error": ""})
}

func handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		mu.Lock()
		isEnabled := config.TwoFAEnabled
		githubEnabled := config.GithubClientID != "" && config.GithubClientSecret != ""
		mu.Unlock()

		errCode := r.URL.Query().Get("err")
		errMsg := ""
		if errCode == "1" {
			errMsg = "账号或密码错误"
		}
		if errCode == "2" {
			errMsg = "2FA 动态码错误"
		}
		if errCode == "3" {
			errMsg = "GitHub 授权失败"
		}
		if errCode == "4" {
			errMsg = "该 GitHub 账号不在允许列表中"
		}

		t, _ := template.New("l").Parse(loginHtml)
		t.Execute(w, map[string]interface{}{
			"TwoFA":         isEnabled,
			"GithubEnabled": githubEnabled,
			"Error":         errMsg,
		})
		return
	}
	ip := getClientIP(r)
	if !checkLoginRateLimit(ip) {
		http.Error(w, "尝试次数过多", 429)
		return
	}
	mu.Lock()
	u, storedVal := config.WebUser, config.WebPass
	twoFAEnabled := config.TwoFAEnabled
	twoFASecret := config.TwoFASecret
	mu.Unlock()

	passMatch := r.FormValue("username") == u && verifyPassword(storedVal, r.FormValue("password"))

	if !passMatch {
		recordLoginFail(ip)
		addSystemLog(ip, "登录失败", "账号或密码错误")
		http.Redirect(w, r, "/login?err=1", http.StatusSeeOther)
		return
	}

	if twoFAEnabled {
		if !totp.Validate(r.FormValue("code"), twoFASecret) {
			recordLoginFail(ip)
			addSystemLog(ip, "登录失败", "2FA 动态码错误")
			http.Redirect(w, r, "/login?err=2", http.StatusSeeOther)
			return
		}
	}

	// 命中旧版散列（无盐 MD5 / 单轮加盐 SHA256）则自动升级为 bcrypt，
	// 避免库泄露后被彩虹表或 GPU 高速爆破
	if !strings.HasPrefix(storedVal, "$2") {
		if newHash, err := hashPasswordBcrypt(r.FormValue("password")); err == nil {
			mu.Lock()
			if config.WebUser == u {
				config.WebPass = newHash
				saveSettingsNoLock()
			}
			mu.Unlock()
		}
	}

	// 登录成功：清掉失败计数，避免此前输错过的 IP 仍被计入封禁阈值
	loginAttempts.Delete(ip)
	blockUntil.Delete(ip)

	sid := make([]byte, 16)
	rand.Read(sid)
	sidStr := hex.EncodeToString(sid)
	mu.Lock()
	sessions[sidStr] = time.Now().Add(sessionTTL)
	mu.Unlock()

	// 登录成功，写入系统日志
	addLog(r, "登录成功", "账号密码登录")

	// 智能判断是否开启安全 Cookie
	secureCookie := isMasterTLS || r.Header.Get("X-Forwarded-Proto") == "https"
	http.SetCookie(w, &http.Cookie{Name: "sid", Value: sidStr, Path: "/", HttpOnly: true, Secure: secureCookie, MaxAge: int(sessionTTL / time.Second), SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func handleLogout(w http.ResponseWriter, r *http.Request) {
	addLog(r, "退出登录", "用户主动登出")
	// 服务端同步吊销会话：仅清 cookie 时，已泄露的 sid 在到期前仍然有效
	if c, err := r.Cookie("sid"); err == nil {
		mu.Lock()
		delete(sessions, c.Value)
		mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: "sid", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// pruneExpiredSessions 定期回收过期会话，防止 sessions map 无界增长。
func pruneExpiredSessions() {
	mu.Lock()
	now := time.Now()
	for sid, exp := range sessions {
		if now.After(exp) {
			delete(sessions, sid)
		}
	}
	mu.Unlock()
}

func handleGithubLogin(w http.ResponseWriter, r *http.Request) {
	mu.Lock()
	clientID := config.GithubClientID
	mu.Unlock()

	if clientID == "" {
		http.Error(w, "GitHub OAuth 未配置", http.StatusInternalServerError)
		return
	}

	// state 绑定本次授权请求与浏览器，回调时校验，抵御登录 CSRF
	// （攻击者无法把自己的 GitHub 会话悄悄绑定到受害者浏览器）
	state := generateSalt()
	secureCookie := isMasterTLS || r.Header.Get("X-Forwarded-Proto") == "https"
	http.SetCookie(w, &http.Cookie{
		Name: "oauth_state", Value: state, Path: "/oauth/github",
		MaxAge: int(oauthStateTTL / time.Second), HttpOnly: true,
		Secure: secureCookie, SameSite: http.SameSiteLaxMode,
	})

	redirectURL := fmt.Sprintf("https://github.com/login/oauth/authorize?client_id=%s&state=%s", clientID, url.QueryEscape(state))
	http.Redirect(w, r, redirectURL, http.StatusTemporaryRedirect)
}

func handleGithubCallback(w http.ResponseWriter, r *http.Request) {
	// 无论成败都立即作废 state cookie，防止重放
	stateCookie, scErr := r.Cookie("oauth_state")
	http.SetCookie(w, &http.Cookie{Name: "oauth_state", Value: "", Path: "/oauth/github", MaxAge: -1})
	gotState := r.URL.Query().Get("state")
	if scErr != nil || stateCookie.Value == "" || gotState == "" ||
		subtle.ConstantTimeCompare([]byte(gotState), []byte(stateCookie.Value)) != 1 {
		addSystemLog(getClientIP(r), "登录失败", "GitHub OAuth state 校验失败")
		http.Redirect(w, r, "/login?err=3", http.StatusSeeOther)
		return
	}

	code := r.URL.Query().Get("code")
	if code == "" {
		http.Redirect(w, r, "/login?err=3", http.StatusSeeOther)
		return
	}

	mu.Lock()
	clientID := config.GithubClientID
	clientSecret := config.GithubClientSecret
	allowedUsersStr := config.GithubAllowedUsers
	mu.Unlock()

	form := url.Values{}
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)
	form.Set("code", code)
	req, _ := http.NewRequest("POST", "https://github.com/login/oauth/access_token", strings.NewReader(form.Encode()))
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		http.Redirect(w, r, "/login?err=3", http.StatusSeeOther)
		return
	}
	defer resp.Body.Close()

	var tokenData struct {
		AccessToken string `json:"access_token"`
	}
	json.NewDecoder(resp.Body).Decode(&tokenData)
	if tokenData.AccessToken == "" {
		http.Redirect(w, r, "/login?err=3", http.StatusSeeOther)
		return
	}

	userReq, _ := http.NewRequest("GET", "https://api.github.com/user", nil)
	userReq.Header.Set("Authorization", "Bearer "+tokenData.AccessToken)
	userReq.Header.Set("Accept", "application/json")

	userResp, err := client.Do(userReq)
	if err != nil {
		http.Redirect(w, r, "/login?err=3", http.StatusSeeOther)
		return
	}
	defer userResp.Body.Close()

	var userData struct {
		Login string `json:"login"`
	}
	json.NewDecoder(userResp.Body).Decode(&userData)

	allowedUsers := strings.Split(allowedUsersStr, ",")
	isAllowed := false
	for _, u := range allowedUsers {
		if strings.TrimSpace(u) != "" && strings.EqualFold(strings.TrimSpace(u), userData.Login) {
			isAllowed = true
			break
		}
	}

	if !isAllowed || userData.Login == "" {
		ip := getClientIP(r)
		recordLoginFail(ip)
		addSystemLog(ip, "登录失败", fmt.Sprintf("GitHub 账号 %s 不在允许列表", userData.Login))
		http.Redirect(w, r, "/login?err=4", http.StatusSeeOther)
		return
	}

	sid := make([]byte, 16)
	rand.Read(sid)
	sidStr := hex.EncodeToString(sid)

	mu.Lock()
	sessions[sidStr] = time.Now().Add(sessionTTL)
	mu.Unlock()

	addLog(r, "GitHub 登录", fmt.Sprintf("通过 GitHub 登录成功 (%s)", userData.Login))
	secureCookie := isMasterTLS || r.Header.Get("X-Forwarded-Proto") == "https"
	http.SetCookie(w, &http.Cookie{Name: "sid", Value: sidStr, Path: "/", HttpOnly: true, Secure: secureCookie, MaxAge: int(sessionTTL / time.Second), SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func handle2FAGenerate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "仅支持 GET 请求")
		return
	}
	mu.Lock()
	u := config.WebUser
	mu.Unlock()
	key, err := totp.Generate(totp.GenerateOpts{Issuer: "GoRelay-Pro", AccountName: u})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "生成 2FA 密钥失败")
		return
	}
	var buf bytes.Buffer
	img, err := qr.Encode(key.URL(), qr.M, qr.Auto)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "生成二维码失败")
		return
	}
	img, _ = barcode.Scale(img, 200, 200)
	_ = png.Encode(&buf, img)
	resp := map[string]string{"secret": key.Secret(), "qr": "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())}
	json.NewEncoder(w).Encode(resp)
}

func handle2FAVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "仅支持 POST 请求")
		return
	}
	var req struct{ Secret, Code string }
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, map[string]bool{"success": false})
		return
	}
	req.Code = strings.TrimSpace(req.Code)
	req.Secret = strings.TrimSpace(req.Secret)
	if req.Secret == "" || !totp.Validate(req.Code, req.Secret) {
		writeJSON(w, map[string]bool{"success": false})
		return
	}
	mu.Lock()
	config.TwoFASecret = req.Secret
	config.TwoFAEnabled = true
	saveSettingsNoLock()
	mu.Unlock()
	addLog(r, "开启 2FA", "已绑定 Google Authenticator")
	writeJSON(w, map[string]bool{"success": true})
}

func handle2FADisable(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	mu.Lock()
	config.TwoFAEnabled = false
	config.TwoFASecret = ""
	saveSettingsNoLock()
	mu.Unlock()
	addLog(r, "关闭 2FA", "已关闭双因素认证")
	json.NewEncoder(w).Encode(map[string]bool{"success": true})
}
