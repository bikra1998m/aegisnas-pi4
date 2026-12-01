package adminapi

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/stretchr/testify/require"
	"github.com/yourorg/aegisnas-pi4/internal/db"
)

// Exercise the actual callback, request cookies, XML signature verification,
// claim mapping and persisted session, rather than just XML unmarshalling.
// All keys are generated locally and only the loopback test IdP is contacted.
func TestAdminSAMLSignedResponseSecurity(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	now := time.Now().UTC()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-idp"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	require.NoError(t, err)
	var issuer *httptest.Server
	issuer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/samlmetadata+xml")
		_, _ = fmt.Fprintf(w, `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="%s">
<IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
<KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>%s</X509Certificate></X509Data></KeyInfo></KeyDescriptor>
<SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="%s/sso"/>
</IDPSSODescriptor></EntityDescriptor>`, issuer.URL, base64.StdEncoding.EncodeToString(der), issuer.URL)
	}))
	t.Cleanup(issuer.Close)
	cfg := loadAdminSSOTestConfigWithProvider(t, "saml", issuer.URL, "https://sp.example.test/metadata", "https://sp.example.test/auth/callback")
	middleware, err := adminSAMLMiddleware(cfg)
	require.NoError(t, err)
	signer, err := dsig.NewSigningContext(key, [][]byte{der})
	require.NoError(t, err)
	signer.IdAttribute = "ID"
	signer.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	require.NoError(t, signer.SetSignatureMethod(dsig.RSASHA256SignatureMethod))

	remove := func(path string) func(*etree.Element) {
		return func(a *etree.Element) {
			e := a.FindElement(path)
			require.NotNil(t, e, path)
			e.Parent().RemoveChild(e)
		}
	}
	foreign := func(path string) func(*etree.Element) {
		return func(a *etree.Element) {
			e := a.FindElement(path)
			require.NotNil(t, e, path)
			e.Space = "foreign"
			e.CreateAttr("xmlns:foreign", "urn:aegis:test:foreign")
		}
	}
	type securityCase struct {
		name      string
		mutate    func(*etree.Element)
		afterSign func(*etree.Element)
		unsigned  bool
		untracked bool
		wantUser  string
	}
	tests := []securityCase{
		{name: "valid_name_id", wantUser: "alice@example.test"},
		{name: "missing_subject", mutate: remove("./Subject")},
		{name: "missing_conditions", mutate: remove("./Conditions")},
		{name: "missing_confirmation_data", mutate: remove("./Subject/SubjectConfirmation/SubjectConfirmationData")},
		{name: "missing_confirmation", mutate: remove("./Subject/SubjectConfirmation")},
		{name: "missing_audience", mutate: remove("./Conditions/AudienceRestriction")},
		{name: "missing_identity", mutate: remove("./Subject/NameID")},
		{name: "empty_identity", mutate: func(a *etree.Element) { a.FindElement("./Subject/NameID").SetText("  ") }},
		{name: "foreign_name_id", mutate: foreign("./Subject/NameID")},
		{name: "foreign_conditions", mutate: foreign("./Conditions")},
		{name: "foreign_confirmation", mutate: foreign("./Subject/SubjectConfirmation")},
		{name: "foreign_confirmation_data", mutate: foreign("./Subject/SubjectConfirmation/SubjectConfirmationData")},
		{name: "foreign_audience", mutate: foreign("./Conditions/AudienceRestriction/Audience")},
		{name: "wrong_audience", mutate: func(a *etree.Element) {
			a.FindElement("./Conditions/AudienceRestriction/Audience").SetText("https://another-sp.example.test")
		}},
		{name: "wrong_recipient", mutate: func(a *etree.Element) {
			a.FindElement("./Subject/SubjectConfirmation/SubjectConfirmationData").CreateAttr("Recipient", "https://another-sp.example.test")
		}},
		{name: "wrong_request", mutate: func(a *etree.Element) {
			a.FindElement("./Subject/SubjectConfirmation/SubjectConfirmationData").CreateAttr("InResponseTo", "_unrelated")
		}},
		{name: "expired", mutate: func(a *etree.Element) {
			a.FindElement("./Conditions").CreateAttr("NotOnOrAfter", now.Add(-time.Hour).Format(time.RFC3339))
		}},
		{name: "unsigned", unsigned: true},
		{name: "untracked", untracked: true},
		{name: "tampered_signature", afterSign: func(a *etree.Element) { a.FindElement("./Subject/NameID").SetText("victim@example.test") }},
	}
	// Attribute-based identity is supported, but every level of its XML path
	// must belong to the assertion namespace. Test namespace confusion through
	// AttributeStatement, Attribute, AttributeValue and nested NameID too.
	for _, path := range []string{"", "./AttributeStatement", "./AttributeStatement/Attribute", "./AttributeStatement/Attribute/AttributeValue", "./AttributeStatement/Attribute/AttributeValue/NameID"} {
		want := "attribute-user@example.test"
		if path != "" {
			want = ""
		}
		tests = append(tests, securityCase{name: "attribute_identity" + path, wantUser: want, mutate: func(a *etree.Element) {
			remove("./Subject/NameID")(a)
			statement := a.CreateElement("saml:AttributeStatement")
			attribute := statement.CreateElement("saml:Attribute")
			attribute.CreateAttr("Name", "uid")
			value := attribute.CreateElement("saml:AttributeValue")
			value.CreateElement("saml:NameID").SetText("attribute-user@example.test")
			if path != "" {
				foreign(path)(a)
			}
		}})
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			requestID := fmt.Sprintf("_request%d", i)
			tracking := httptest.NewRecorder()
			relay, err := middleware.RequestTracker.TrackRequest(tracking, httptest.NewRequest(http.MethodGet, cfg.Integrations.AdminSSO.RedirectURL, nil), requestID)
			require.NoError(t, err)
			a := (&saml.Assertion{ID: fmt.Sprintf("_assertion%d", i), Version: "2.0", IssueInstant: now,
				Issuer: saml.Issuer{Value: issuer.URL},
				Subject: &saml.Subject{NameID: &saml.NameID{Value: "alice@example.test"}, SubjectConfirmations: []saml.SubjectConfirmation{{
					Method: "urn:oasis:names:tc:SAML:2.0:cm:bearer", SubjectConfirmationData: &saml.SubjectConfirmationData{
						InResponseTo: requestID, Recipient: cfg.Integrations.AdminSSO.RedirectURL, NotOnOrAfter: now.Add(5 * time.Minute)},
				}}}, Conditions: &saml.Conditions{NotBefore: now.Add(-time.Minute), NotOnOrAfter: now.Add(5 * time.Minute),
					AudienceRestrictions: []saml.AudienceRestriction{{Audience: saml.Audience{Value: cfg.Integrations.AdminSSO.ClientID}}}},
			}).Element()
			if tc.mutate != nil {
				tc.mutate(a)
			}
			if !tc.unsigned {
				a, err = signer.SignEnveloped(a)
				require.NoError(t, err)
			}
			if tc.afterSign != nil {
				tc.afterSign(a)
			}
			response := (&saml.Response{ID: fmt.Sprintf("_response%d", i), Version: "2.0", InResponseTo: requestID,
				IssueInstant: now, Destination: cfg.Integrations.AdminSSO.RedirectURL, Issuer: &saml.Issuer{Value: issuer.URL},
				Status: saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}},
			}).Element()
			response.AddChild(a)
			doc := etree.NewDocument()
			doc.SetRoot(response)
			xml, err := doc.WriteToBytes()
			require.NoError(t, err)
			form := url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString(xml)}, "RelayState": {relay}}
			req := httptest.NewRequest(http.MethodPost, cfg.Integrations.AdminSSO.RedirectURL, strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if !tc.untracked {
				for _, cookie := range tracking.Result().Cookies() {
					req.AddCookie(cookie)
				}
			}
			var before, after int
			require.NoError(t, db.DB.QueryRow(`SELECT COUNT(*) FROM api_tokens`).Scan(&before))
			res := httptest.NewRecorder()
			require.NotPanics(t, func() { HandleAdminSSOCallback(res, req) })
			require.Equal(t, http.StatusFound, res.Code)
			require.NoError(t, db.DB.QueryRow(`SELECT COUNT(*) FROM api_tokens`).Scan(&after))
			if tc.wantUser == "" {
				require.Contains(t, res.Header().Get("Location"), "/login?sso_error=")
				require.Equal(t, before, after, "invalid assertion created a token")
			} else {
				require.Contains(t, res.Header().Get("Location"), "/login#sso_token=")
				require.Equal(t, before+1, after)
				token := parseTokenFromRedirect(t, res.Header().Get("Location"))
				var subject string
				require.NoError(t, db.DB.QueryRow(`SELECT subject FROM admin_sessions WHERE token_hash = ?`, hashToken(token)).Scan(&subject))
				require.Equal(t, "saml:"+tc.wantUser, subject)
			}
		})
	}
}
