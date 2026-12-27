package utils

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

// Pure Go standard-library WebAuthn / FIDO2 passkey verifier supporting ES256 (COSE -7, P-256)
// and RS256 (COSE -257, RSA PKCS#1 v1.5) with zero external supply-chain dependencies.

type webAuthnChallenge struct {
	Challenge string
	UserID    string
	Action    string // "register" or "login"
	RPID      string
	ExpiresAt time.Time
}

var (
	webAuthnChallengeMu sync.Mutex
	webAuthnChallenges  = map[string]webAuthnChallenge{}
)

func issueWebAuthnChallenge(action, userID, rpID string) (string, error) {
	ch, err := GenerateRandomToken(32)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	webAuthnChallengeMu.Lock()
	defer webAuthnChallengeMu.Unlock()
	for k, v := range webAuthnChallenges {
		if now.After(v.ExpiresAt) {
			delete(webAuthnChallenges, k)
		}
	}
	webAuthnChallenges[ch] = webAuthnChallenge{
		Challenge: ch,
		UserID:    userID,
		Action:    action,
		RPID:      rpID,
		ExpiresAt: now.Add(5 * time.Minute),
	}
	return ch, nil
}

func consumeWebAuthnChallenge(ch, expectedAction string) (webAuthnChallenge, bool) {
	webAuthnChallengeMu.Lock()
	defer webAuthnChallengeMu.Unlock()
	rec, ok := webAuthnChallenges[ch]
	if !ok {
		return webAuthnChallenge{}, false
	}
	delete(webAuthnChallenges, ch)
	if rec.Action != expectedAction || time.Now().UTC().After(rec.ExpiresAt) {
		return webAuthnChallenge{}, false
	}
	return rec, true
}

// EffectiveWebAuthnRPID derives the RP ID from ARS0N_RP_ID or the request's Host header.
func EffectiveWebAuthnRPID(r *http.Request) string {
	if env := strings.TrimSpace(os.Getenv("ARS0N_RP_ID")); env != "" {
		return env
	}
	host := strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))
	if host == "" {
		host = strings.TrimSpace(r.Host)
	}
	if idx := strings.LastIndex(host, ":"); idx > 0 && !strings.Contains(host[idx:], "]") {
		host = host[:idx]
	}
	if host == "" {
		return "localhost"
	}
	return strings.ToLower(host)
}

func isAllowedWebAuthnOrigin(origin, rpID string) bool {
	u, err := url.Parse(strings.TrimSpace(origin))
	if err != nil || u.Host == "" {
		return false
	}
	if envOrigins := strings.TrimSpace(os.Getenv("ARS0N_ALLOWED_ORIGINS")); envOrigins != "" {
		for _, item := range strings.Split(envOrigins, ",") {
			if strings.EqualFold(strings.TrimSpace(item), origin) {
				return true
			}
		}
	}
	h := strings.ToLower(u.Hostname())
	if h == rpID || strings.HasSuffix(h, "."+rpID) {
		if u.Scheme == "https" {
			return true
		}
		if !IsPublicMode() && u.Scheme == "http" && (h == "localhost" || h == "127.0.0.1") {
			return true
		}
	}
	return false
}

// --- Minimal deterministic CBOR decoder for WebAuthn attestationObject & COSE_Key ---

type cborReader struct {
	data []byte
	pos  int
}

func (c *cborReader) readByte() (byte, error) {
	if c.pos >= len(c.data) {
		return 0, errors.New("unexpected end of CBOR data")
	}
	b := c.data[c.pos]
	c.pos++
	return b, nil
}

func (c *cborReader) readBytes(n int) ([]byte, error) {
	if n < 0 || c.pos+n > len(c.data) {
		return nil, errors.New("CBOR length exceeds input")
	}
	out := c.data[c.pos : c.pos+n]
	c.pos += n
	return out, nil
}

func (c *cborReader) readUint(ai byte) (uint64, error) {
	switch {
	case ai < 24:
		return uint64(ai), nil
	case ai == 24:
		b, err := c.readByte()
		return uint64(b), err
	case ai == 25:
		bs, err := c.readBytes(2)
		if err != nil {
			return 0, err
		}
		return uint64(binary.BigEndian.Uint16(bs)), nil
	case ai == 26:
		bs, err := c.readBytes(4)
		if err != nil {
			return 0, err
		}
		return uint64(binary.BigEndian.Uint32(bs)), nil
	case ai == 27:
		bs, err := c.readBytes(8)
		if err != nil {
			return 0, err
		}
		return binary.BigEndian.Uint64(bs), nil
	default:
		return 0, fmt.Errorf("unsupported CBOR additional info %d", ai)
	}
}

func (c *cborReader) decodeValue(depth int) (interface{}, error) {
	if depth > 16 {
		return nil, errors.New("CBOR nesting limit exceeded")
	}
	head, err := c.readByte()
	if err != nil {
		return nil, err
	}
	major := head >> 5
	ai := head & 0x1f
	switch major {
	case 0: // unsigned int
		v, err := c.readUint(ai)
		return int64(v), err
	case 1: // negative int
		v, err := c.readUint(ai)
		return -1 - int64(v), err
	case 2: // byte string
		n, err := c.readUint(ai)
		if err != nil {
			return nil, err
		}
		bs, err := c.readBytes(int(n))
		if err != nil {
			return nil, err
		}
		cp := make([]byte, len(bs))
		copy(cp, bs)
		return cp, nil
	case 3: // text string
		n, err := c.readUint(ai)
		if err != nil {
			return nil, err
		}
		bs, err := c.readBytes(int(n))
		if err != nil {
			return nil, err
		}
		return string(bs), nil
	case 4: // array
		n, err := c.readUint(ai)
		if err != nil {
			return nil, err
		}
		if n > 1024 {
			return nil, errors.New("CBOR array too large")
		}
		arr := make([]interface{}, 0, n)
		for i := uint64(0); i < n; i++ {
			v, err := c.decodeValue(depth + 1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
		return arr, nil
	case 5: // map
		n, err := c.readUint(ai)
		if err != nil {
			return nil, err
		}
		if n > 256 {
			return nil, errors.New("CBOR map too large")
		}
		m := make(map[interface{}]interface{}, n)
		for i := uint64(0); i < n; i++ {
			k, err := c.decodeValue(depth + 1)
			if err != nil {
				return nil, err
			}
			v, err := c.decodeValue(depth + 1)
			if err != nil {
				return nil, err
			}
			m[k] = v
		}
		return m, nil
	case 6: // tag
		if _, err := c.readUint(ai); err != nil {
			return nil, err
		}
		return c.decodeValue(depth + 1)
	case 7: // simple/bool/null
		switch ai {
		case 20:
			return false, nil
		case 21:
			return true, nil
		case 22, 23:
			return nil, nil
		default:
			return nil, fmt.Errorf("unsupported CBOR simple value %d", ai)
		}
	default:
		return nil, errors.New("invalid CBOR major type")
	}
}

// parseAttestationAuthData extracts credentialID, COSE public key bytes, algorithm, and sign count
// from a WebAuthn authenticatorData buffer carrying the AT (0x40) flag.
func parseAttestationAuthData(authData []byte, expectedRPID string) (credID string, coseKey []byte, alg int, signCount uint32, err error) {
	if len(authData) < 55 {
		return "", nil, 0, 0, errors.New("authenticatorData too short for attestation")
	}
	wantRPHash := sha256.Sum256([]byte(expectedRPID))
	if subtle.ConstantTimeCompare(authData[:32], wantRPHash[:]) != 1 {
		return "", nil, 0, 0, errors.New("authenticatorData rpIdHash mismatch")
	}
	flags := authData[32]
	if flags&0x01 == 0 {
		return "", nil, 0, 0, errors.New("user presence (UP) flag not set")
	}
	if flags&0x40 == 0 {
		return "", nil, 0, 0, errors.New("attested credential data (AT) flag not set")
	}
	signCount = binary.BigEndian.Uint32(authData[33:37])
	// bytes 37..52 = AAGUID (16 bytes); 53..54 = credIdLen
	credLen := int(binary.BigEndian.Uint16(authData[53:55]))
	if credLen <= 0 || 55+credLen >= len(authData) {
		return "", nil, 0, 0, errors.New("invalid credentialId length")
	}
	credIDBytes := authData[55 : 55+credLen]
	coseStart := 55 + credLen
	reader := &cborReader{data: authData[coseStart:]}
	val, derr := reader.decodeValue(0)
	if derr != nil {
		return "", nil, 0, 0, fmt.Errorf("failed decoding COSE public key: %w", derr)
	}
	coseMap, ok := val.(map[interface{}]interface{})
	if !ok {
		return "", nil, 0, 0, errors.New("COSE public key is not a CBOR map")
	}
	algVal, ok := coseMap[int64(3)].(int64)
	if !ok {
		return "", nil, 0, 0, errors.New("COSE public key missing alg parameter")
	}
	coseRaw := make([]byte, reader.pos)
	copy(coseRaw, authData[coseStart:coseStart+reader.pos])
	if _, _, kerr := decodeCOSEPublicKey(coseRaw); kerr != nil {
		return "", nil, 0, 0, kerr
	}
	return base64.RawURLEncoding.EncodeToString(credIDBytes), coseRaw, int(algVal), signCount, nil
}

func decodeCOSEPublicKey(coseBytes []byte) (crypto.PublicKey, int, error) {
	reader := &cborReader{data: coseBytes}
	val, err := reader.decodeValue(0)
	if err != nil {
		return nil, 0, err
	}
	m, ok := val.(map[interface{}]interface{})
	if !ok {
		return nil, 0, errors.New("COSE key is not a map")
	}
	kty, _ := m[int64(1)].(int64)
	alg, _ := m[int64(3)].(int64)
	switch {
	case kty == 2 && alg == -7: // EC2 + ES256 (P-256)
		crv, _ := m[int64(-1)].(int64)
		x, xok := m[int64(-2)].([]byte)
		y, yok := m[int64(-3)].([]byte)
		if crv != 1 || !xok || !yok || len(x) != 32 || len(y) != 32 {
			return nil, 0, errors.New("invalid ES256 P-256 COSE key coordinates")
		}
		pub := &ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(x),
			Y:     new(big.Int).SetBytes(y),
		}
		if !pub.Curve.IsOnCurve(pub.X, pub.Y) {
			return nil, 0, errors.New("ES256 key point is not on P-256 curve")
		}
		return pub, -7, nil
	case kty == 3 && alg == -257: // RSA + RS256
		nBytes, nok := m[int64(-1)].([]byte)
		eBytes, eok := m[int64(-2)].([]byte)
		if !nok || !eok || len(nBytes) < 128 || len(eBytes) == 0 || len(eBytes) > 8 {
			return nil, 0, errors.New("invalid RS256 COSE key parameters")
		}
		eVal := 0
		for _, b := range eBytes {
			eVal = (eVal << 8) | int(b)
		}
		if eVal < 3 {
			return nil, 0, errors.New("invalid RSA exponent")
		}
		return &rsa.PublicKey{
			N: new(big.Int).SetBytes(nBytes),
			E: eVal,
		}, -257, nil
	default:
		return nil, 0, fmt.Errorf("unsupported COSE key type %d / alg %d (supported: ES256 -7, RS256 -257)", kty, alg)
	}
}

// VerifyWebAuthnAssertion verifies a passkey login assertion signature and sign counter.
func VerifyWebAuthnAssertion(coseKey, authData, clientDataJSON, signature []byte, expectedRPID, expectedChallenge string, storedSignCount uint32) (uint32, error) {
	var cd struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
		Origin    string `json:"origin"`
	}
	if err := json.Unmarshal(clientDataJSON, &cd); err != nil {
		return 0, errors.New("invalid clientDataJSON")
	}
	if cd.Type != "webauthn.get" {
		return 0, errors.New("unexpected WebAuthn ceremony type")
	}
	if subtle.ConstantTimeCompare([]byte(cd.Challenge), []byte(expectedChallenge)) != 1 {
		return 0, errors.New("WebAuthn challenge mismatch")
	}
	if !isAllowedWebAuthnOrigin(cd.Origin, expectedRPID) {
		return 0, fmt.Errorf("WebAuthn origin %q is not allowed for RP %q", cd.Origin, expectedRPID)
	}
	if len(authData) < 37 {
		return 0, errors.New("authenticatorData too short")
	}
	wantRPHash := sha256.Sum256([]byte(expectedRPID))
	if subtle.ConstantTimeCompare(authData[:32], wantRPHash[:]) != 1 {
		return 0, errors.New("authenticatorData rpIdHash mismatch")
	}
	if authData[32]&0x01 == 0 {
		return 0, errors.New("user presence flag not set")
	}
	newSignCount := binary.BigEndian.Uint32(authData[33:37])
	if (storedSignCount > 0 || newSignCount > 0) && newSignCount <= storedSignCount {
		return 0, errors.New("authenticator sign count did not increase (possible cloned credential)")
	}

	clientHash := sha256.Sum256(clientDataJSON)
	signedPayload := make([]byte, 0, len(authData)+len(clientHash))
	signedPayload = append(signedPayload, authData...)
	signedPayload = append(signedPayload, clientHash[:]...)
	digest := sha256.Sum256(signedPayload)

	pub, alg, err := decodeCOSEPublicKey(coseKey)
	if err != nil {
		return 0, err
	}
	switch alg {
	case -7:
		ecPub := pub.(*ecdsa.PublicKey)
		if !ecdsa.VerifyASN1(ecPub, digest[:], signature) {
			return 0, errors.New("invalid ES256 passkey signature")
		}
	case -257:
		rsaPub := pub.(*rsa.PublicKey)
		if err := rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, digest[:], signature); err != nil {
			return 0, errors.New("invalid RS256 passkey signature")
		}
	default:
		return 0, errors.New("unsupported passkey algorithm")
	}
	return newSignCount, nil
}

// --- WebAuthn HTTP Handlers ---

func HandleWebAuthnRegisterBegin(w http.ResponseWriter, r *http.Request) {
	u := AuthUserFromContext(r.Context())
	if u == nil {
		WriteError(w, http.StatusUnauthorized, "unauthorized", "Authentication required")
		return
	}
	rpID := EffectiveWebAuthnRPID(r)
	ch, err := issueWebAuthnChallenge("register", u.ID, rpID)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "challenge_error", "Failed to generate passkey challenge")
		return
	}

	exclude := []map[string]interface{}{}
	if dbPool != nil {
		rows, qerr := dbPool.Query(r.Context(), `SELECT credential_id FROM webauthn_credentials WHERE user_id = $1`, u.ID)
		if qerr == nil {
			defer rows.Close()
			for rows.Next() {
				var cid string
				if rows.Scan(&cid) == nil {
					exclude = append(exclude, map[string]interface{}{"type": "public-key", "id": cid})
				}
			}
		}
	}

	WriteJSON(w, http.StatusOK, map[string]interface{}{
		"publicKey": map[string]interface{}{
			"challenge": ch,
			"rp":        map[string]string{"name": "Ars0n Framework", "id": rpID},
			"user": map[string]string{
				"id":          base64.RawURLEncoding.EncodeToString([]byte(u.ID)),
				"name":        u.Email,
				"displayName": u.DisplayName,
			},
			"pubKeyCredParams": []map[string]interface{}{
				{"type": "public-key", "alg": -7},
				{"type": "public-key", "alg": -257},
			},
			"timeout":            300000,
			"attestation":        "none",
			"excludeCredentials": exclude,
			"authenticatorSelection": map[string]interface{}{
				"residentKey":      "preferred",
				"userVerification": "preferred",
			},
		},
	})
}

func HandleWebAuthnRegisterFinish(w http.ResponseWriter, r *http.Request) {
	u := AuthUserFromContext(r.Context())
	if u == nil {
		WriteError(w, http.StatusUnauthorized, "unauthorized", "Authentication required")
		return
	}
	var req struct {
		Label             string   `json:"label"`
		ClientDataJSON    string   `json:"clientDataJSON"`    // base64url
		AttestationObject string   `json:"attestationObject"` // base64url
		Transports        []string `json:"transports"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_body", "Invalid JSON payload")
		return
	}
	clientData, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(req.ClientDataJSON, "="))
	if err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_client_data", "Invalid clientDataJSON encoding")
		return
	}
	attBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(req.AttestationObject, "="))
	if err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_attestation", "Invalid attestationObject encoding")
		return
	}

	var cd struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
		Origin    string `json:"origin"`
	}
	if err := json.Unmarshal(clientData, &cd); err != nil || cd.Type != "webauthn.create" {
		WriteError(w, http.StatusBadRequest, "invalid_client_data", "Unexpected WebAuthn registration ceremony")
		return
	}
	rec, ok := consumeWebAuthnChallenge(cd.Challenge, "register")
	if !ok || rec.UserID != u.ID {
		WriteError(w, http.StatusBadRequest, "invalid_challenge", "Passkey registration challenge expired or invalid")
		return
	}
	if !isAllowedWebAuthnOrigin(cd.Origin, rec.RPID) {
		WriteError(w, http.StatusForbidden, "invalid_origin", "Passkey origin does not match RP ID")
		return
	}

	cborR := &cborReader{data: attBytes}
	attVal, derr := cborR.decodeValue(0)
	if derr != nil {
		WriteError(w, http.StatusBadRequest, "invalid_attestation", "Failed to decode attestationObject CBOR")
		return
	}
	attMap, ok := attVal.(map[interface{}]interface{})
	if !ok {
		WriteError(w, http.StatusBadRequest, "invalid_attestation", "attestationObject is not a CBOR map")
		return
	}
	authData, ok := attMap["authData"].([]byte)
	if !ok {
		WriteError(w, http.StatusBadRequest, "invalid_attestation", "attestationObject missing authData")
		return
	}
	credID, coseKey, alg, signCount, perr := parseAttestationAuthData(authData, rec.RPID)
	if perr != nil {
		WriteError(w, http.StatusBadRequest, "invalid_credential", perr.Error())
		return
	}
	label := strings.TrimSpace(req.Label)
	if label == "" {
		label = "Passkey"
	}
	if len(label) > 80 {
		label = label[:80]
	}
	if req.Transports == nil {
		req.Transports = []string{}
	}

	var rowID string
	err = dbPool.QueryRow(r.Context(), `
		INSERT INTO webauthn_credentials (user_id, credential_id, public_key_cose, public_key_alg, sign_count, label, transports)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING id::text
	`, u.ID, credID, coseKey, alg, int64(signCount), label, req.Transports).Scan(&rowID)
	if err != nil {
		WriteError(w, http.StatusConflict, "credential_exists", "Could not register passkey (it may already be enrolled)")
		return
	}
	RecordSecurityAudit(r.Context(), u.ID, "webauthn_registered", "webauthn_credential", rowID, ClientIPFromRequest(r), map[string]interface{}{"label": label, "alg": alg})
	WriteJSON(w, http.StatusCreated, map[string]interface{}{
		"id":            rowID,
		"credential_id": credID,
		"label":         label,
	})
}

func HandleWebAuthnLoginBegin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email string `json:"email"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	rpID := EffectiveWebAuthnRPID(r)
	ch, err := issueWebAuthnChallenge("login", "", rpID)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "challenge_error", "Failed to generate login challenge")
		return
	}

	allow := []map[string]interface{}{}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if email != "" && dbPool != nil {
		rows, qerr := dbPool.Query(r.Context(), `
			SELECT c.credential_id, c.transports
			  FROM webauthn_credentials c
			  JOIN users u ON u.id = c.user_id
			 WHERE LOWER(u.email) = $1 AND u.disabled_at IS NULL
		`, email)
		if DatabaseUnavailable(qerr) {
			WriteDatabaseUnavailable(w)
			return
		}
		if qerr == nil {
			defer rows.Close()
			for rows.Next() {
				var cid string
				var transports []string
				if rows.Scan(&cid, &transports) == nil {
					entry := map[string]interface{}{"type": "public-key", "id": cid}
					if len(transports) > 0 {
						entry["transports"] = transports
					}
					allow = append(allow, entry)
				}
			}
		}
	}

	WriteJSON(w, http.StatusOK, map[string]interface{}{
		"publicKey": map[string]interface{}{
			"challenge":        ch,
			"rpId":             rpID,
			"timeout":          300000,
			"userVerification": "preferred",
			"allowCredentials": allow,
		},
	})
}

func HandleWebAuthnLoginFinish(w http.ResponseWriter, r *http.Request) {
	ip := ClientIPFromRequest(r)
	now := time.Now().UTC()
	if ok, retry := loginRateLimiter.check("ip:"+ip, now); !ok {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", retry))
		WriteError(w, http.StatusTooManyRequests, "rate_limited", "Too many authentication attempts. Try again shortly.")
		return
	}

	var req struct {
		CredentialID      string `json:"credentialId"`
		ClientDataJSON    string `json:"clientDataJSON"`
		AuthenticatorData string `json:"authenticatorData"`
		Signature         string `json:"signature"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_body", "Invalid JSON payload")
		return
	}
	clientData, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(req.ClientDataJSON, "="))
	if err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_client_data", "Invalid clientDataJSON encoding")
		return
	}
	authData, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(req.AuthenticatorData, "="))
	if err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_auth_data", "Invalid authenticatorData encoding")
		return
	}
	sig, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(req.Signature, "="))
	if err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_signature", "Invalid signature encoding")
		return
	}

	var cd struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(clientData, &cd); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_client_data", "Malformed clientDataJSON")
		return
	}
	rec, ok := consumeWebAuthnChallenge(cd.Challenge, "login")
	if !ok {
		loginRateLimiter.recordFailure("ip:"+ip, now)
		WriteError(w, http.StatusUnauthorized, "invalid_challenge", "Passkey challenge expired or invalid")
		return
	}

	credID := strings.TrimRight(strings.TrimSpace(req.CredentialID), "=")
	var (
		rowID, userID, email, displayName, role string
		totpEnabled                             bool
		coseKey                                 []byte
		signCount                               int64
		disabledAt                              *time.Time
	)
	err = dbPool.QueryRow(r.Context(), `
		SELECT c.id::text, c.user_id::text, c.public_key_cose, c.sign_count,
		       u.email, u.display_name, u.role, u.totp_enabled, u.disabled_at
		  FROM webauthn_credentials c
		  JOIN users u ON u.id = c.user_id
		 WHERE c.credential_id = $1
	`, credID).Scan(&rowID, &userID, &coseKey, &signCount, &email, &displayName, &role, &totpEnabled, &disabledAt)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		WriteDatabaseError(w, err, "Could not check the passkey")
		return
	}
	if err != nil || disabledAt != nil {
		loginRateLimiter.recordFailure("ip:"+ip, now)
		WriteError(w, http.StatusUnauthorized, "invalid_credentials", "Passkey not recognized or account disabled")
		return
	}

	newSignCount, verr := VerifyWebAuthnAssertion(coseKey, authData, clientData, sig, rec.RPID, rec.Challenge, uint32(signCount))
	if verr != nil {
		loginRateLimiter.recordFailure("ip:"+ip, now)
		RecordSecurityAudit(r.Context(), userID, "webauthn_login_failed", "user", userID, ip, map[string]interface{}{"reason": verr.Error()})
		WriteError(w, http.StatusUnauthorized, "invalid_credentials", "Passkey verification failed")
		return
	}

	_, _ = dbPool.Exec(r.Context(), `UPDATE webauthn_credentials SET sign_count = $1, last_used_at = NOW() WHERE id = $2`, int64(newSignCount), rowID)
	loginRateLimiter.reset("ip:" + ip)

	csrfToken, sessID, serr := createBrowserSession(r.Context(), w, r, userID)
	if serr != nil {
		WriteDatabaseError(w, serr, "Failed to create session")
		return
	}
	RecordSecurityAudit(r.Context(), userID, "login_passkey", "auth_session", sessID, ip, nil)
	WriteJSON(w, http.StatusOK, map[string]interface{}{
		"authenticated": true,
		"csrf_token":    csrfToken,
		"user": map[string]interface{}{
			"id":           userID,
			"email":        email,
			"display_name": displayName,
			"role":         role,
			"totp_enabled": totpEnabled,
		},
	})
}

func HandleListWebAuthnCredentials(w http.ResponseWriter, r *http.Request) {
	u := AuthUserFromContext(r.Context())
	if u == nil {
		WriteError(w, http.StatusUnauthorized, "unauthorized", "Authentication required")
		return
	}
	rows, err := dbPool.Query(r.Context(), `
		SELECT id::text, credential_id, label, public_key_alg, created_at, last_used_at
		  FROM webauthn_credentials
		 WHERE user_id = $1
		 ORDER BY created_at DESC
	`, u.ID)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed to list passkeys")
		return
	}
	defer rows.Close()
	out := []map[string]interface{}{}
	for rows.Next() {
		var id, cid, label string
		var alg int
		var createdAt time.Time
		var lastUsed *time.Time
		if rows.Scan(&id, &cid, &label, &alg, &createdAt, &lastUsed) == nil {
			out = append(out, map[string]interface{}{
				"id":            id,
				"credential_id": cid,
				"label":         label,
				"alg":           alg,
				"created_at":    createdAt,
				"last_used_at":  lastUsed,
			})
		}
	}
	WriteJSON(w, http.StatusOK, map[string]interface{}{"credentials": out})
}

func HandleDeleteWebAuthnCredential(w http.ResponseWriter, r *http.Request) {
	u := AuthUserFromContext(r.Context())
	if u == nil {
		WriteError(w, http.StatusUnauthorized, "unauthorized", "Authentication required")
		return
	}
	id := mux.Vars(r)["id"]
	tag, err := dbPool.Exec(r.Context(), `DELETE FROM webauthn_credentials WHERE id = $1 AND user_id = $2`, id, u.ID)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed to delete passkey")
		return
	}
	if tag.RowsAffected() == 0 {
		WriteError(w, http.StatusNotFound, "not_found", "Passkey not found")
		return
	}
	RecordSecurityAudit(r.Context(), u.ID, "webauthn_deleted", "webauthn_credential", id, ClientIPFromRequest(r), nil)
	WriteJSON(w, http.StatusOK, map[string]interface{}{"deleted": true})
}
