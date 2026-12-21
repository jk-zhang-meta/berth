package cage

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jk-zhang-meta/berth/internal/pkg/httpwire"
	utls "github.com/refraction-networking/utls"
	"github.com/stretchr/testify/require"
)

func TestClaudeBun15OAuthProfileSpecs(t *testing.T) {
	pqProfile, err := ProfileForPreset(PresetClaudeBun15OAuth)
	require.NoError(t, err)
	require.Equal(t, PresetClaudeBun15OAuth, pqProfile.Preset)
	require.Equal(t, "anthropic", pqProfile.Provider)
	require.Equal(t, PlaneOAuth, pqProfile.Plane)
	require.Equal(t, ALPNModeNone, pqProfile.ALPNMode)
	require.True(t, pqProfile.EnablePSKCache)
	require.Equal(t, httpwire.PresetClaudeOAuthAxios115Bun, pqProfile.HeaderOrderPreset)

	classicProfile, err := ProfileForPreset(PresetClaudeBun15OAuthClassic)
	require.NoError(t, err)
	require.Equal(t, PresetClaudeBun15OAuthClassic, classicProfile.Preset)
	require.Equal(t, ALPNModeNone, classicProfile.ALPNMode)
	require.Equal(t, httpwire.PresetClaudeOAuthAxios115Bun, classicProfile.HeaderOrderPreset)
	require.NotEqual(t, pqProfile.ProfileHash(), classicProfile.ProfileHash())

	// Legacy Node24 OAuth preset remains intact.
	node24Profile, err := ProfileForPreset(PresetClaudeNode24OAuth)
	require.NoError(t, err)
	require.Equal(t, httpwire.PresetClaudeOAuthAxios115, node24Profile.HeaderOrderPreset)
}

func TestBuildClientHelloSpec_ClaudeBun15OAuthAndClassic(t *testing.T) {
	pqSpec, err := BuildClientHelloSpec(PresetClaudeBun15OAuth)
	require.NoError(t, err)
	require.Equal(t, uint16(utls.VersionTLS12), pqSpec.TLSVersMin)
	require.Equal(t, uint16(utls.VersionTLS13), pqSpec.TLSVersMax)
	require.Len(t, pqSpec.CipherSuites, 18)
	require.Equal(t, claudeBun15CipherSuites, pqSpec.CipherSuites)

	classicSpec, err := BuildClientHelloSpec(PresetClaudeBun15OAuthClassic)
	require.NoError(t, err)
	require.Len(t, classicSpec.CipherSuites, 18)
	require.Equal(t, claudeBun15CipherSuites, classicSpec.CipherSuites)

	inspectSpec := func(t *testing.T, spec *utls.ClientHelloSpec, wantCurves []utls.CurveID, wantKeyShareGroups []utls.CurveID) {
		t.Helper()
		var (
			hasALPN      bool
			gotCurves    []utls.CurveID
			gotSigAlgs   []utls.SignatureScheme
			gotKeyShares []utls.CurveID
			pskIdx       = -1
			pskOmitEmpty bool
		)
		for i, ext := range spec.Extensions {
			switch e := ext.(type) {
			case *utls.ALPNExtension:
				hasALPN = true
			case *utls.SupportedCurvesExtension:
				gotCurves = e.Curves
			case *utls.SignatureAlgorithmsExtension:
				gotSigAlgs = e.SupportedSignatureAlgorithms
			case *utls.KeyShareExtension:
				for _, ks := range e.KeyShares {
					gotKeyShares = append(gotKeyShares, ks.Group)
				}
			case *utls.UtlsPreSharedKeyExtension:
				pskIdx = i
				pskOmitEmpty = e.OmitEmptyPsk
			}
		}
		require.False(t, hasALPN, "Bun 1.5.0 OAuth ClientHello must omit ALPN")
		require.Equal(t, wantCurves, gotCurves)
		require.Equal(t, wantKeyShareGroups, gotKeyShares)
		require.Equal(t, claudeBun15SigAlgs, gotSigAlgs)
		require.Equal(t, tlsSignatureSchemeMLDSA65, gotSigAlgs[0])
		require.Equal(t, tlsSignatureSchemeMLDSA87, gotSigAlgs[1])
		require.Equal(t, tlsSignatureSchemeMLDSA44, gotSigAlgs[2])
		require.Equal(t, len(spec.Extensions)-1, pskIdx, "PSK extension must be final extension per RFC 8446 4.2.11")
		require.True(t, pskOmitEmpty, "PSK extension must omit empty PSK on first handshake")
	}

	inspectSpec(
		t,
		pqSpec,
		[]utls.CurveID{utls.X25519MLKEM768, utls.X25519, utls.CurveP256, utls.CurveP384},
		[]utls.CurveID{utls.X25519MLKEM768, utls.X25519},
	)
	inspectSpec(
		t,
		classicSpec,
		[]utls.CurveID{utls.X25519, utls.CurveP256, utls.CurveP384},
		[]utls.CurveID{utls.X25519},
	)
}

func TestClaudeBun15OAuth_RealTLSHandshakeAndClientHelloWireShape(t *testing.T) {
	certHolder := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	tlsCert := certHolder.TLS.Certificates[0]
	rootPool := x509.NewCertPool()
	rootPool.AddCert(certHolder.Certificate())
	certHolder.Close()

	runHandshake := func(t *testing.T, preset string) (clientHelloRecordLen int, negotiatedALPN string, negotiatedVersion uint16, clientHelloExtTypes []uint16) {
		t.Helper()
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		require.NoError(t, err)
		defer func() { _ = ln.Close() }()

		type serverResult struct {
			rawRecordLen int
			extTypes     []uint16
			alpn         string
			version      uint16
			err          error
		}
		resCh := make(chan serverResult, 1)

		go func() {
			rawConn, acceptErr := ln.Accept()
			if acceptErr != nil {
				resCh <- serverResult{err: acceptErr}
				return
			}
			defer func() { _ = rawConn.Close() }()

			// Peek first TLS ClientHello record before handing to crypto/tls.
			var hdr [5]byte
			if _, err := io.ReadFull(rawConn, hdr[:]); err != nil {
				resCh <- serverResult{err: err}
				return
			}
			recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
			recBody := make([]byte, recLen)
			if _, err := io.ReadFull(rawConn, recBody); err != nil {
				resCh <- serverResult{err: err}
				return
			}
			fullRecord := append(hdr[:], recBody...)
			extTypes := parseClientHelloExtensionTypes(recBody)

			replayConn := &prefixReadConn{Conn: rawConn, prefix: fullRecord}
			srvTLS := tls.Server(replayConn, &tls.Config{
				Certificates: []tls.Certificate{tlsCert},
				NextProtos:   []string{"h2", "http/1.1"},
			})
			if err := srvTLS.Handshake(); err != nil {
				resCh <- serverResult{err: err}
				return
			}
			st := srvTLS.ConnectionState()
			resCh <- serverResult{
				rawRecordLen: len(fullRecord),
				extTypes:     extTypes,
				alpn:         st.NegotiatedProtocol,
				version:      st.Version,
			}
		}()

		rawDial, err := (&net.Dialer{Timeout: 5 * time.Second}).Dial("tcp4", ln.Addr().String())
		require.NoError(t, err)
		defer func() { _ = rawDial.Close() }()

		spec, err := BuildClientHelloSpec(preset)
		require.NoError(t, err)

		uConn := utls.UClient(rawDial, &utls.Config{
			ServerName:                         "127.0.0.1",
			RootCAs:                            rootPool,
			OmitEmptyPsk:                       true,
			PreferSkipResumptionOnNilExtension: true,
		}, utls.HelloCustom)
		require.NoError(t, uConn.ApplyPreset(spec))

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		require.NoError(t, uConn.HandshakeContext(ctx))

		res := <-resCh
		require.NoError(t, res.err)
		return res.rawRecordLen, res.alpn, res.version, res.extTypes
	}

	pqLen, pqALPN, pqVer, pqExts := runHandshake(t, PresetClaudeBun15OAuth)
	require.Equal(t, "", pqALPN, "PQ Bun 1.5.0 OAuth must not advertise ALPN")
	require.Equal(t, uint16(tls.VersionTLS13), pqVer)
	require.Greater(t, pqLen, 1200, "PQ ClientHello with X25519MLKEM768 key share should exceed 1200 bytes")
	require.NotContains(t, pqExts, uint16(16), "must not send ALPN extension (16)")
	require.NotContains(t, pqExts, uint16(41), "must omit empty pre_shared_key extension (41) on first handshake")

	classicLen, classicALPN, classicVer, classicExts := runHandshake(t, PresetClaudeBun15OAuthClassic)
	require.Equal(t, "", classicALPN, "Classic Bun 1.5.0 OAuth must not advertise ALPN")
	require.Equal(t, uint16(tls.VersionTLS13), classicVer)
	require.Less(t, classicLen, 512, "Classic ClientHello fallback must stay compact (<512 bytes)")
	require.NotContains(t, classicExts, uint16(16), "must not send ALPN extension (16)")
	require.NotContains(t, classicExts, uint16(41), "must omit empty pre_shared_key extension (41) on first handshake")
}

type prefixReadConn struct {
	net.Conn
	prefix []byte
}

func (c *prefixReadConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

func parseClientHelloExtensionTypes(handshakeMsg []byte) []uint16 {
	// Handshake header: 1 byte type (0x01 ClientHello) + 3 bytes len.
	if len(handshakeMsg) < 4+2+32+1 || handshakeMsg[0] != 0x01 {
		return nil
	}
	pos := 4 + 2 + 32 // skip header, legacy_version, random
	// legacy_session_id
	sidLen := int(handshakeMsg[pos])
	pos += 1 + sidLen
	if pos+2 > len(handshakeMsg) {
		return nil
	}
	// cipher_suites
	csLen := int(binary.BigEndian.Uint16(handshakeMsg[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(handshakeMsg) {
		return nil
	}
	// compression_methods
	cmLen := int(handshakeMsg[pos])
	pos += 1 + cmLen
	if pos+2 > len(handshakeMsg) {
		return nil
	}
	// extensions
	extTotal := int(binary.BigEndian.Uint16(handshakeMsg[pos : pos+2]))
	pos += 2
	end := pos + extTotal
	if end > len(handshakeMsg) {
		end = len(handshakeMsg)
	}
	var out []uint16
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(handshakeMsg[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(handshakeMsg[pos+2 : pos+4]))
		pos += 4 + extLen
		out = append(out, extType)
	}
	return out
}
