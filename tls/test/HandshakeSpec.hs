{-# LANGUAGE OverloadedStrings #-}

module HandshakeSpec where

import Control.Concurrent (
    MVar,
    forkIO,
    newEmptyMVar,
    putMVar,
    takeMVar,
    threadDelay,
 )
import Control.Concurrent.Async (concurrently_, withAsync)
import qualified Control.Concurrent.STM as STM
import qualified Control.Exception as E
import Control.Monad
import Crypto.Cipher.AES (AES128)
import Crypto.Cipher.Types (AEADMode (..), AuthTag (..), aeadInit, aeadSimpleEncrypt, cipherInit)
import Crypto.Error (throwCryptoError)
import qualified Crypto.Hash as H
import qualified Crypto.MAC.HMAC as HMAC
import qualified Crypto.PubKey.DH as DH
import Data.Bits (shiftR, xor)
import qualified Data.ByteArray as BA
import qualified Data.ByteString as B
import qualified Data.ByteString.Lazy as L
import Data.IORef
import Data.List
import Data.Maybe
import Data.Word (Word16, Word64, Word8)
import Data.X509 (ExtKeyUsageFlag (..))
import Data.X509.Validation (FailedReason (..))
import Network.TLS
import Network.TLS.Extra.Cipher
import Network.TLS.Extra.CipherCBC
import Network.TLS.Extra.FFDHE (ffdhe2048, ffdhe8192)
import Network.TLS.Internal
import Network.TLS.QUIC (errorToAlertDescription, hkdfExpandLabel, hkdfExtract)
import Test.Hspec
import Test.Hspec.QuickCheck
import System.Timeout (timeout)
import Test.QuickCheck

import API
import Arbitrary
import Certificate (arbitraryRSACredentialWithPurpose, arbitraryX509WithKey)
import Deprecated
import PipeChan
import PubKey (rsaParams)
import Run
import Session

spec :: Spec
spec = do
    describe "pipe" $ do
        it "can setup a channel" pipe_work
    describe "channel binding" $ do
        prop "is unavailable before the handshake" binding_before_handshake
    describe "handshake" $ do
        prop "can run TLS 1.2" handshake_simple
        prop "can run TLS 1.3" handshake13_simple
        prop "can update key for TLS 1.3" handshake_update_key
        prop "tells close_notify from an EOF" $ handshake_close_notify True
        prop "tells an EOF without close_notify" $ handshake_close_notify False
        it
            "rejects more than 32 consecutive TLS 1.3 KeyUpdates"
            handshake_key_update_flood
        it
            "can disable the consecutive TLS 1.3 KeyUpdate limit"
            handshake_key_update_unlimited
        it
            "does not disable TLS 1.3 KeyUpdates with non-positive limits"
            handshake_key_update_non_positive
        prop "can prevent downgrade attack" handshake13_downgrade
        it "negotiates TLS 1.2 with a ClientHello naming a higher version" $
            handshake_high_legacy_version TLS12 (Version 0x0309)
        it "keeps to the TLS 1.3 server's record size limit" $
            record_size_limit_negotiated TLS13 False
        it "keeps to the TLS 1.3 client's record size limit" $
            record_size_limit_negotiated TLS13 True
        it "keeps to the TLS 1.2 server's record size limit" $
            record_size_limit_negotiated TLS12 False
        it "keeps to the TLS 1.2 client's record size limit" $
            record_size_limit_negotiated TLS12 True
        it "ignores the client's record size limit the TLS 1.3 server does not take" $
            record_size_limit_unnegotiated TLS13 True
        it "ignores the server's record size limit the TLS 1.3 client did not offer" $
            record_size_limit_unnegotiated TLS13 False
        it "ignores the client's record size limit the TLS 1.2 server does not take" $
            record_size_limit_unnegotiated TLS12 True
        it "ignores the server's record size limit the TLS 1.2 client did not offer" $
            record_size_limit_unnegotiated TLS12 False
        it "rejects ec_point_formats without uncompressed" $
            handshake12_ec_point_formats
                (B.pack [1, 1])
                rejectedAsIllegalParameter
        it "rejects an empty ec_point_formats" $
            handshake12_ec_point_formats (B.pack [0]) rejectedAsDecodeError
        prop "can negotiate hash and signature" handshake_hashsignatures
        prop "can negotiate cipher suite" handshake_ciphersuites
        it "rejects a cipher outside the server callback candidates" $
            handshake_rejects_server_cipher_callback_escape
        it "rejects a TLS 1.2-only cipher selected for TLS 1.3" $
            handshake_rejects_legacy_cipher_in_tls13
        prop "can negotiate group" handshake_groups
        prop "can negotiate elliptic curve" handshake_ec
        prop "can fallback for certificate with cipher" handshake_cert_fallback_cipher
        prop
            "can fallback for certificate with hash and signature"
            handshake_cert_fallback_hs
        prop "can handle server key usage" handshake_server_key_usage
        it "accepts a TLS 1.2 server certificate permitting server auth" $
            handshake_server_key_purpose TLS12 KeyUsagePurpose_ServerAuth True
        it "accepts a TLS 1.3 server certificate permitting server auth" $
            handshake_server_key_purpose TLS13 KeyUsagePurpose_ServerAuth True
        it "rejects a TLS 1.2 server certificate restricted to client auth" $
            handshake_server_key_purpose TLS12 KeyUsagePurpose_ClientAuth False
        it "rejects a TLS 1.3 server certificate restricted to client auth" $
            handshake_server_key_purpose TLS13 KeyUsagePurpose_ClientAuth False
        prop "can handle client key usage" handshake_client_key_usage
        it "rejects a client certificate restricted to server auth" $
            handshake_client_key_purpose [KeyUsagePurpose_ClientAuth] False
        it "accepts a client certificate for server auth if allowed" $
            handshake_client_key_purpose
                [KeyUsagePurpose_ClientAuth, KeyUsagePurpose_ServerAuth]
                True
        prop "can authenticate client" handshake_client_auth
        it "rejects a TLS 1.3 CertificateVerify algorithm unfit for the key" $
            handshake13_client_cert_verify_unfit_sigalg
        it "rejects a primitive SEQUENCE as an ECDSA signature" $
            handshake13_client_cert_verify_malformed_ecdsa $ \sig ->
                B.cons (B.head sig `xor` 0x20) (B.tail sig)
        it "rejects a BIT STRING in an ECDSA signature" $
            handshake13_client_cert_verify_malformed_ecdsa $ \_ ->
                B.pack [0x30, 0x06, 0x02, 0x01, 0x01, 0x03, 0x01, 0x09]
        it "rejects a TLS 1.2 CertificateVerify algorithm for another key type" $
            handshake12_client_cert_verify_sigalg
                ECDSA_SECP256R1_SHA256
                rejectedAsIllegalParameter
        it "rejects a TLS 1.2 CertificateVerify that does not fit the RSA key" $
            handshake12_client_cert_verify_sigalg
                RSA_PSS_PSS_SHA256
                rejectedAsDecryptError
        it "rejects a TLS 1.2 ServerKeyExchange algorithm for another key type" $
            handshake12_server_key_xchg_sigalg
                ECDSA_SECP256R1_SHA256
                rejectedAsIllegalParameter
        it "rejects a TLS 1.2 ServerKeyExchange that does not fit the RSA key" $
            handshake12_server_key_xchg_sigalg
                RSA_PSS_PSS_SHA256
                rejectedAsDecryptError
        it "refuses a TLS 1.2 signature algorithm it cannot sign with" $
            handshake12_unimplemented_sigalg
        it "reports the signature schemes of a TLS 1.2 handshake" $
            handshake_info_signature_schemes TLS12
        it "reports the signature schemes of a TLS 1.3 handshake" $
            handshake_info_signature_schemes TLS13
        it "chooses a TLS 1.2 cipher in the client's order when asked" $
            handshake_client_cipher_order
                TLS12
                cipher_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
                cipher_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        it "chooses a TLS 1.3 cipher in the client's order when asked" $
            handshake_client_cipher_order
                TLS13
                cipher13_CHACHA20_POLY1305_SHA256
                cipher13_AES_128_GCM_SHA256
        it "tells why a server certificate is rejected, with the chain in PEM" $
            handshake_certificate_rejection_details
        it "tells the client certificate on a TLS 1.2 resumption" $
            handshake_client_cert_on_resumption TLS12
        it "tells the client certificate on a TLS 1.3 resumption" $
            handshake_client_cert_on_resumption TLS13
        it "refuses a server certificate with a 1024-bit RSA key" $
            handshake_short_rsa_key False
        it "refuses a client certificate with a 1024-bit RSA key" $
            handshake_short_rsa_key True
        it "refuses a server certificate with an RSA key over the upper bound" $
            handshake_long_rsa_key False
        it "refuses a client certificate with an RSA key over the upper bound" $
            handshake_long_rsa_key True
        it "refuses a custom DH prime outside the bounds of its size" $
            handshake_dh_prime_size
        prop "can receive client authentication failure" handshake_client_auth_fail
        it "reports a late TLS 1.3 client authentication failure on receive" $
            handshake13_client_auth_late_fail
        it "accepts an empty TLS 1.2 client certificate when the hook does" $
            handshake_client_auth_empty TLS12
        it "accepts an empty TLS 1.3 client certificate when the hook does" $
            handshake_client_auth_empty TLS13
        it "rejects a TLS 1.2 client omitting the requested certificate" $
            handshake12_client_cert_omitted
        it "rejects a TLS 1.2 server omitting Certificate" $
            handshake12_server_message_omitted 11
        it "answers a corrupt certificate with bad_certificate" $
            handshake12_corrupt_certificate False
        it "answers an empty certificate with decode_error" $
            handshake12_corrupt_certificate True
        it "rejects a TLS 1.2 server omitting ServerKeyExchange for ECDHE" $
            handshake12_server_message_omitted 12
        it "requests only defined certificate types in TLS 1.2" $
            handshake12_cert_request_types
        prop "can handle extended main secret" handshake_ems
        prop "can resume with extended main secret" handshake_resumption_ems
        prop "can handle ALPN" handshake_alpn
        it "rejects an unoffered ALPN selection from the server hook" $
            handshake_alpn_rejects_unoffered_server_selection
        it "rejects an unoffered ALPN selection received by the client" $
            handshake_alpn_rejects_unoffered_client_selection
        prop "can handle SNI" handshake_sni
        it "sends no SNI for an empty server name" handshake_sni_empty
        it "refuses a non-ASCII host name on the client" handshake_sni_non_ascii
        it "rejects multiple host_names in SNI" $
            handshake_sni_illegal ["example.com", "example.org"]
        it "rejects a host_name with a control character in SNI" $
            handshake_sni_illegal ["example\0.com"]
        it "rejects a non-ASCII host_name in SNI" $
            handshake_sni_illegal ["ex\xc4\x85mple.com"]
        prop "can handshake with TLS 1.2 CBC" handshake_cbc
        prop "can re-negotiate with TLS 1.2" handshake12_renegotiation
        it "keeps application data that arrives during a TLS 1.2 renegotiation" $
            handshake12_renegotiation_interleaved
        it "ignores HelloRequest during a TLS 1.2 handshake" $
            handshake12_hello_request_ignored
        it "rejects SCSV in a secure renegotiation" $
            handshake12_renegotiation_tampered $ \ch ->
                ch{chCiphers = chCiphers ch ++ [CipherId 0xff]}
        it "rejects a secure renegotiation without renegotiation_info" $
            handshake12_renegotiation_tampered $ \ch ->
                ch
                    { chExtensions =
                        filter
                            (\(ExtensionRaw eid _) -> eid /= EID_SecureRenegotiation)
                            (chExtensions ch)
                    }
        prop "can resume session with TLS 1.2" handshake12_session_resumption
        prop
            "rejects resuming a TLS 1.2 session without its cipher"
            handshake12_session_resumption_cipher_missing
        prop "can resume session ticket with TLS 1.2" handshake12_session_ticket
        prop
            "resumes with the cipher of the TLS 1.2 session"
            handshake12_resumption_cipher
        prop
            "refuses another cipher on a TLS 1.2 resumption"
            handshake12_resumption_other_cipher
        prop
            "keeps SNI when it does not resume a TLS 1.2 session"
            handshake12_resumption_other_sni
        prop "can decline to issue a TLS 1.2 ticket" handshake12_ticket_declined
        prop
            "does not take an empty session ID for a resumption"
            handshake12_empty_session_id
        prop "does not offer a session without EMS" handshake12_no_ems_session
        it "sends no session ticket to a TLS 1.2 client that did not ask" $
            handshake12_session_ticket_unoffered
        prop "can handshake with TLS 1.3 Full" handshake13_full
        prop "can handshake with TLS 1.3 HRR" handshake13_hrr
        prop "can handshake with TLS 1.3 PSK" handshake13_psk
        it "does not resume a TLS 1.2 session with a TLS 1.3 PSK" $
            handshake13_psk_tls12_session
        prop "refuses a duplicate extension" handshake_duplicate_extension
        it "reads on after user_canceled in TLS 1.2" $ recv_user_canceled TLS12
        it "reads on after user_canceled in TLS 1.3" $ recv_user_canceled TLS13
        prop "can handshake with TLS 1.3 PSK ticket" handshake13_psk_ticket
        prop
            "can handshake with a PSK of a group no longer supported"
            handshake13_psk_group_removed
        prop "issues no ticket without supportedSession" handshake13_no_session
        prop "can handshake with TLS 1.3 PSK -> HRR" handshake13_psk_fallback
        it "binds the PSK to the transcript after HRR" handshake13_psk_hrr_binder
        prop "can handshake with TLS 1.3 0RTT" handshake13_0rtt
        it "rejects TLS 1.3 early data when ALPN changes" $
            handshake13_0rtt_alpn
        it "tells that early data is not offered" handshake13_0rtt_not_offered
        it "tells that early data is accepted, without re-sending" $
            handshake13_0rtt_no_resend True 100
        it "drops data after rejected early data until allowed" $
            handshake13_0rtt_no_resend False 100
        it "does not send rejected early data beyond max_early_data_size" $
            handshake13_0rtt_no_resend False 10000
        prop "can handshake with TLS 1.3 0RTT -> PSK" handshake13_0rtt_fallback
        it "keeps the application's data and asks it about 0RTT" $
            handshake13_0rtt_app_data True
        it "refuses 0RTT, not the resumption, when the application says so" $
            handshake13_0rtt_app_data False
        it "does not use up the session for a stale 0RTT ClientHello" $
            handshake13_0rtt_only_once True
        it "refuses 0RTT, not the resumption, when the session is used up" $
            handshake13_0rtt_only_once False
        it "caps the RTT of a ticket in the freshness check" $
            handshake13_0rtt_wrapped_rtt
        it "sends the age 0 of a ticket received in the client's future" $
            handshake13_0rtt_client_clock_back
        it "authenticates a server rejecting the PSK of 0RTT" $
            handshake13_0rtt_psk_rejected False
        it "authenticates a server rejecting the PSK of 0RTT, asking a cert" $
            handshake13_0rtt_psk_rejected True
        it "skips rejected early data in many records" $
            handshake13_0rtt_skip (replicate 5 100) True
        it "skips rejected early data beyond serverEarlyDataSize" $
            handshake13_0rtt_skip [10000] True
        it "refuses rejected early data over a record's worth" $
            handshake13_0rtt_skip [16384, 4000] False
        it "keeps early data within max_early_data_size, sending the rest later" $
            handshake13_0rtt_cap CapAccepted
        it "resends only the early data sent, when rejected beyond max_early_data_size" $
            handshake13_0rtt_cap CapRejected
        it "gives up on sending beyond max_early_data_size" $
            handshake13_0rtt_cap CapGivingUp
        prop "can handshake with TLS 1.3 EE" handshake13_ee_groups
        prop "can handshake with TLS 1.3 EC groups" handshake13_ec
        prop "can handshake with TLS 1.3 FFDHE groups" handshake13_ffdhe
        mapM_
            ( \grp ->
                prop ("can handshake with " ++ show grp) $
                    handshake13_kem grp
            )
            [ MLKEM512
            , MLKEM768
            , MLKEM1024
            , X25519MLKEM768
            , P256MLKEM768
            , P384MLKEM1024
            ]
        mapM_
            ( \(n, nm) -> do
                prop ("can handshake with an " ++ nm ++ " server certificate") $
                    handshake13_mldsa n
                prop ("can handshake with an " ++ nm ++ " client certificate") $
                    handshake13_mldsa_client n
            )
            [(0, "ML-DSA-44"), (1, "ML-DSA-65"), (2, "ML-DSA-87")]
        it "rejects a CertificateVerify whose scheme is not the key's" $
            handshake13_mldsa_wrong_scheme
        it "rejects an X25519MLKEM768 key share with a zero X25519 part" $
            handshake13_x25519mlkem768_zero_x25519
        it "orders key_share as supported_groups by default" $
            handshake13_key_share_order id
        it "orders key_share as supported_groups whatever the hook returns" $
            handshake13_key_share_order (const [FFDHE2048, X25519, X25519MLKEM768])
        it "sends no pending flight when interrupted asynchronously" $
            handshake13_flight_async
        prop "can handshake with TLS 1.3 Post-handshake auth" post_handshake_auth
        prop
            "delivers data while an asynchronous post-handshake auth is pending"
            post_handshake_auth_async
        it "wakes up a thread waiting for an asynchronous post-handshake auth" $
            post_handshake_auth_async_wait True
        it "fails an asynchronous post-handshake auth with a rejected certificate" $
            post_handshake_auth_async_wait False
        it "fails the waiter when the transport breaks" $
            post_handshake_auth_async_reset
        it "fails the waiter when a receive is interrupted inside a record" $
            post_handshake_auth_async_interrupted
        it "fails the waiter when the server says bye" $
            post_handshake_auth_async_bye
        it "keeps reading after bye when the response arrives" $
            post_handshake_auth_async_bye_read
        it "gives up waiting for a post-handshake auth, then gets the result" $
            post_handshake_auth_async_with
        it "closes the connection when a synchronous post-handshake auth fails" $
            post_handshake_auth_sync_fail
        it "commits the client certificate of a post-handshake auth at Finished" $
            post_handshake_auth_async_finished
        it
            "keeps record alignment when a slow record follows client auth"
            handshake13_client_auth_slow_record
        it "rejects a too short TLS 1.2 AEAD record with bad_record_mac" $
            short_record_bad_record_mac TLS12 cipher_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        it "rejects a too short TLS 1.2 CBC record with bad_record_mac" $
            short_record_bad_record_mac TLS12 cipher_ECDHE_RSA_AES128CBC_SHA256
        it "rejects a too short TLS 1.3 record with bad_record_mac" $
            short_record_bad_record_mac TLS13 cipher13_AES_128_GCM_SHA256
        it "rejects a TLS 1.3 alert in clear after the handshake" $
            plaintext_alert13_rejected
        it "rejects a TLS 1.2 ChangeCipherSpec before the keys" $
            early_ccs12_rejected
        it "rejects a ServerHello as the first client message" $
            server_first_message_unexpected 2
        it "rejects a Finished as the first client message" $
            server_first_message_unexpected 20
        it "rejects an unknown handshake type as the first client message" $
            server_first_message_unexpected 254
        it "rejects a ChangeCipherSpec before the first ClientHello" $
            server_ccs_interleaved 0
        it "rejects a ChangeCipherSpec inside a fragmented ClientHello" $
            server_ccs_interleaved 2
        it "rejects an SSLv2-style record header at once" $
            server_first_record_type_unexpected 0x80 0x3fff
        it "rejects an unknown record type" $
            server_first_record_type_unexpected 24 0
        it "rejects application data inside a TLS 1.3 handshake message" $
            handshake13_interleaved_app_data
        it "rejects an unexpected handshake message after the handshake" $
            handshake13_unexpected_post_handshake
        it "treats a warning-level error alert as an error" $
            handshake13_warning_error_alert
        it "treats a fatal-level close_notify as a closure" $
            handshake13_fatal_close_notify
        it "rejects a protected change_cipher_spec in the handshake" $
            handshake13_protected_ccs
        it "rejects an empty handshake record before a ClientHello" $
            handshake_empty_handshake_record True
        it "rejects an empty handshake record inside a ClientHello" $
            handshake_empty_handshake_record False
        it "accepts a TLS 1.2 ClientHello in one-byte records" $
            handshake_one_byte_records TLS12 Nothing
        it "accepts a TLS 1.3 ClientHello in one-byte records" $
            handshake_one_byte_records TLS13 Nothing
        it "rejects a ClientHello in more records than the limit" $
            handshake_one_byte_records TLS13 (Just 8)
        it "rejects a message after ClientHello in its record" $
            handshake13_trailing_after_hello True
        it "rejects a message after ServerHello in its record" $
            handshake13_trailing_after_hello False
        it "rejects a message after ServerHello in its record with 0-RTT" $
            handshake13_0rtt_trailing_after_server_hello
        it "rejects a message after KeyUpdate in its record" $
            handshake13_trailing_after_key_update
        prop "offers a PSK for the same SNI" $ handshake13_psk_sni True
        prop "does not offer a PSK for another SNI" $ handshake13_psk_sni False
        it "resumes with the second PSK when the first is unknown" $
            handshake13_second_psk
        it "keeps the key shares for a HelloRetryRequest with only a cookie" $
            handshake13_hrr_without_key_share True
        it "rejects a HelloRetryRequest that changes nothing" $
            handshake13_hrr_without_key_share False
        it "rejects a second ClientHello with another random" $
            handshake13_hrr_second_hello otherRandom (Just "changed")
        it "rejects a second ClientHello with an extension added" $
            handshake13_hrr_second_hello extensionAdded (Just "changed")
        it "rejects a second ClientHello with the first key_share" $
            handshake13_hrr_second_hello firstKeyShare (Just "key_share")
        it "accepts a second ClientHello with extensions reordered" $
            handshake13_hrr_second_hello reordered Nothing
        it "rejects a legacy_version above TLS 1.2 with supported_versions" $ do
            params <- fixGroupsX25519 <$> generate arbitraryPairParams13
            serverRefusesHello
                params
                (\ch -> ch{chVersion = TLS13})
                (refusedWith ProtocolVersion)
        it "rejects supported_versions without TLS 1.2 in a TLS 1.2 server" $ do
            (cli, srv) <- fixGroupsX25519 <$> generate arbitraryPairParams13
            let cli' = cli{clientSupported = (clientSupported cli){supportedVersions = [TLS13]}}
                srv' = srv{serverSupported = (serverSupported srv){supportedVersions = [TLS12]}}
            serverRefusesHello (cli', srv') id (refusedWith ProtocolVersion)
        it "rejects a ServerHello legacy_version other than TLS 1.2" $ do
            params <- fixGroupsX25519 <$> generate arbitraryPairParams13
            clientRefusesHello
                params
                (\sh -> sh{shVersion = TLS13})
                (refusedWith ProtocolVersion)
        it "rejects supported_versions in a ServerHello choosing TLS 1.2" $ do
            params <- fixGroupsX25519 <$> generate arbitraryPairParams13
            let tls12 (ExtensionRaw EID_SupportedVersions _) =
                    toExtensionRaw $ SupportedVersionsServerHello TLS12
                tls12 e = e
            clientRefusesHello
                params
                (\sh -> sh{shExtensions = map tls12 $ shExtensions sh})
                (refusedFor IllegalParameter "supported_versions")
        it "rejects a TLS 1.2 ServerHello in a TLS 1.3 client" $ do
            (cli, srv) <- fixGroupsX25519 <$> generate arbitraryPairParams13
            let cli' = cli{clientSupported = (clientSupported cli){supportedVersions = [TLS13]}}
                noVersions (ExtensionRaw eid _) = eid /= EID_SupportedVersions
            clientRefusesHello
                (cli', srv)
                (\sh -> sh{shExtensions = filter noVersions $ shExtensions sh})
                (refusedWith ProtocolVersion)
        it "rejects ALPN in a TLS 1.3 ServerHello" $ do
            (cli, srv) <- fixGroupsX25519 <$> generate arbitraryPairParams13
            let cli' = cli{clientHooks = (clientHooks cli){onSuggestALPN = return $ Just ["h2"]}}
                alpn = toExtensionRaw $ ApplicationLayerProtocolNegotiation ["h2"]
            clientRefusesHello
                (cli', srv)
                (\sh -> sh{shExtensions = shExtensions sh ++ [alpn]})
                (refusedWith IllegalParameter)
        it "rejects supported_versions in EncryptedExtensions" $ do
            params <- fixGroupsX25519 <$> generate arbitraryPairParams13
            let versions = toExtensionRaw $ SupportedVersionsServerHello TLS13
                tamper (EncryptedExtensions13 exts) =
                    pure $ EncryptedExtensions13 $ exts ++ [versions]
                tamper h = pure h
            withPairContext params $ \(cctx, sctx) -> do
                contextHookSetHandshake13Recv cctx tamper
                concurrently_
                    (handshake sctx `shouldThrow` anyTLSException)
                    (handshake cctx `shouldThrow` refusedWith IllegalParameter)
        it "rejects a TLS 1.3 ClientHello without signature_algorithms" $ do
            params <- fixGroupsX25519 <$> generate arbitraryPairParams13
            serverRefusesHello
                params
                (withoutExt EID_SignatureAlgorithms)
                (refusedWith MissingExtension)
        it "rejects a TLS 1.3 ClientHello with key_share but no supported_groups" $ do
            params <- fixGroupsX25519 <$> generate arbitraryPairParams13
            serverRefusesHello
                params
                (withoutExt EID_SupportedGroups)
                (refusedWith MissingExtension)
        it "rejects a key_share for a group not in supported_groups" $ do
            params <- fixGroupsX25519 <$> generate arbitraryPairParams13
            let p256 (ExtensionRaw EID_SupportedGroups _) = toExtensionRaw $ SupportedGroups [P256]
                p256 e = e
            serverRefusesHello
                params
                (\ch -> ch{chExtensions = map p256 $ chExtensions ch})
                (refusedWith IllegalParameter)
        it "rejects data after the content of supported_groups" $ do
            params <- fixGroupsX25519 <$> generate arbitraryPairParams13
            let trailing (ExtensionRaw EID_SupportedGroups bs) =
                    ExtensionRaw EID_SupportedGroups $ B.snoc bs 0
                trailing e = e
            serverRefusesHello
                params
                (\ch -> ch{chExtensions = map trailing $ chExtensions ch})
                (refusedWith DecodeError)
        it "updates the keys before the record limit" $
            handshake13_key_usage_limit
        it "answers several update_requested with a single KeyUpdate" $
            handshake13_single_key_update_response
        it "stops early data at the record limit" $
            handshake13_0rtt_key_usage_limit
        it "rejects a two-byte TLS 1.2 ChangeCipherSpec" $
            malformed_ccs_unexpected
                TLS12
                cipher_ECDHE_RSA_WITH_AES_128_GCM_SHA256
                [P256]
                [P256]
        it "rejects a two-byte TLS 1.3 ChangeCipherSpec" $
            malformed_ccs_unexpected TLS13 cipher13_AES_128_GCM_SHA256 [X25519] [X25519]
        it "sends ChangeCipherSpec of TLS 1.3 with the next message" $
            handshake13_ccs_not_alone
        it "rejects a two-byte TLS 1.3 ChangeCipherSpec after HelloRetryRequest" $
            malformed_ccs_unexpected
                TLS13
                cipher13_AES_128_GCM_SHA256
                [P256, X25519]
                [X25519]

--------------------------------------------------------------

-- | Both channel bindings already answer with 'Maybe', and a caller may
-- reasonably ask for one on a context whose handshake has not run -- or has
-- failed.  The answer is that there is no binding, not a crash.
binding_before_handshake :: (ClientParams, ServerParams) -> IO ()
binding_before_handshake params = withPairContext params $ \(cCtx, sCtx) ->
    forM_ [cCtx, sCtx] $ \ctx -> do
        getTLSUnique ctx `shouldReturn` Nothing
        getTLSExporter ctx `shouldReturn` Nothing

pipe_work :: IO ()
pipe_work = do
    pipe <- newPipe
    _ <- runPipe pipe

    let bSize = 16
    n <- generate (choose (1, 32))

    let d1 = B.replicate (bSize * n) 40
    let d2 = B.replicate (bSize * n) 45

    d1' <- writePipeC pipe d1 >> readPipeS pipe (B.length d1)
    d1' `shouldBe` d1

    d2' <- writePipeS pipe d2 >> readPipeC pipe (B.length d2)
    d2' `shouldBe` d2

--------------------------------------------------------------

handshake_simple :: (ClientParams, ServerParams) -> IO ()
handshake_simple = runTLSSimple

--------------------------------------------------------------

newtype CSP13 = CSP13 (ClientParams, ServerParams) deriving (Show)

instance Arbitrary CSP13 where
    arbitrary = CSP13 <$> arbitraryPairParams13

handshake13_simple :: CSP13 -> IO ()
handshake13_simple (CSP13 params) = runTLSSimple13 params hs
  where
    cgrps = supportedGroups $ clientSupported $ fst params
    sgrps = supportedGroups $ serverSupported $ snd params
    hs = if unsafeHead cgrps `elem` sgrps then FullHandshake else HelloRetryRequest

handshake_rejects_server_cipher_callback_escape :: IO ()
handshake_rejects_server_cipher_callback_escape = do
    (clientParam, serverParam) <- generate arbitraryPairParams13
    let params = cipherSelectionParams clientParam serverParam selectLegacy
    withPairContextWith (id, id) params $ \(cctx, sctx) ->
        concurrently_
            (handshake sctx `shouldThrow` serverRejectedCipherEscape)
            (handshake cctx `shouldThrow` anyTLSException)
  where
    selectLegacy _ _ = cipher_ECDHE_RSA_AES128CBC_SHA256

handshake_rejects_legacy_cipher_in_tls13 :: IO ()
handshake_rejects_legacy_cipher_in_tls13 = do
    (clientParam, serverParam) <- generate arbitraryPairParams13
    let params = cipherSelectionParams clientParam serverParam defaultSelection
    withPairContextWith (id, id) params $ \(cctx, sctx) -> do
        contextHookSetHandshakeRecv cctx tamperCipher
        concurrently_
            (handshake sctx `shouldThrow` anyTLSException)
            (handshake cctx `shouldThrow` clientRejectedLegacyCipher)
  where
    defaultSelection _ = unsafeHead
    tamperCipher (ServerHello sh) =
        pure $
            ServerHello
                sh
                    { shCipher =
                        CipherId $ cipherID cipher_ECDHE_RSA_AES128CBC_SHA256
                    }
    tamperCipher hs = pure hs

cipherSelectionParams
    :: ClientParams
    -> ServerParams
    -> (Version -> [Cipher] -> Cipher)
    -> (ClientParams, ServerParams)
cipherSelectionParams clientParam serverParam select =
    ( clientParam{clientSupported = supported}
    , serverParam
        { serverSupported = supported
        , serverHooks =
            (serverHooks serverParam)
                { onCipherChoosing = select
                }
        }
    )
  where
    supported =
        defaultSupported
            { supportedVersions = [TLS13]
            , supportedCiphers =
                [ cipher13_AES_128_GCM_SHA256
                , cipher_ECDHE_RSA_AES128CBC_SHA256
                ]
            }

serverRejectedCipherEscape :: TLSException -> Bool
serverRejectedCipherEscape (HandshakeFailed (Error_Protocol msg alert)) =
    msg == "onCipherChoosing selected a cipher outside the candidate list"
        && alert == InternalError
serverRejectedCipherEscape _ = False

clientRejectedLegacyCipher :: TLSException -> Bool
clientRejectedLegacyCipher (HandshakeFailed (Error_Protocol msg alert)) =
    msg == "server selected a cipher invalid for the negotiated version"
        && alert == IllegalParameter
clientRejectedLegacyCipher _ = False

anyTLSException :: TLSException -> Bool
anyTLSException = const True

handshake_key_update_flood :: IO ()
handshake_key_update_flood = do
    params <- generate arbitraryPairParams13
    withPairContextWith (id, id) params $ \(cctx, sctx) ->
        concurrently_
            ( do
                handshake sctx
                recvData sctx `shouldReturn` "after 32 key updates"
                recvData sctx `shouldThrow` excessiveKeyUpdate
            )
            ( do
                handshake cctx
                replicateM_ 32 $ void $ updateKey cctx OneWay
                sendData cctx "after 32 key updates"
                replicateM_ 33 $ void $ updateKey cctx OneWay
                sendData cctx "after 33 key updates"
            )
  where
    excessiveKeyUpdate
        (Terminated _ _ (Error_Misc "too many consecutive KeyUpdate messages")) = True
    excessiveKeyUpdate _ = False

handshake_key_update_unlimited :: IO ()
handshake_key_update_unlimited = do
    (cparams, sparams0) <- generate arbitraryPairParams13
    let shared0 = serverShared sparams0
        limits = (sharedLimit shared0){limitKeyUpdate = Nothing}
        sparams = sparams0{serverShared = shared0{sharedLimit = limits}}
    withPairContextWith (id, id) (cparams, sparams) $ \(cctx, sctx) ->
        concurrently_
            ( do
                handshake sctx
                recvData sctx `shouldReturn` "after 33 key updates"
            )
            ( do
                handshake cctx
                replicateM_ 33 $ void $ updateKey cctx OneWay
                sendData cctx "after 33 key updates"
            )

handshake_key_update_non_positive :: IO ()
handshake_key_update_non_positive =
    forM_ [0, -1] $ \limit -> do
        (cparams, sparams0) <- generate arbitraryPairParams13
        let shared0 = serverShared sparams0
            limits = (sharedLimit shared0){limitKeyUpdate = Just limit}
            sparams = sparams0{serverShared = shared0{sharedLimit = limits}}
        withPairContextWith (id, id) (cparams, sparams) $ \(cctx, sctx) ->
            concurrently_
                ( do
                    handshake sctx
                    recvData sctx `shouldReturn` "after key update"
                )
                ( do
                    handshake cctx
                    void $ updateKey cctx OneWay
                    sendData cctx "after key update"
                )

--------------------------------------------------------------

handshake_cbc :: IO ()
handshake_cbc = do
    clientCiphers <- generate $ cipherGen >>= shuffle
    serverCiphers <- generate $ cipherGen >>= shuffle
    clientGroups <- generate $ groupGen >>= shuffle
    serverGroups <- generate $ groupGen >>= shuffle
    (clientParam, serverParam) <- generate $
        arbitraryPairParamsWithVersionsAndCiphers
            ([TLS12], [TLS12])
            (clientCiphers, serverCiphers)
    let clientParam' = clientParam {
            clientSupported = (clientSupported clientParam)
                { supportedGroups = clientGroups } }
        serverParam' = serverParam {
            serverSupported = (serverSupported serverParam)
                { supportedGroups = serverGroups } }
    let ciphers = clientCiphers `intersect` serverCiphers
        groups = clientGroups `intersect` serverGroups
     in if compat ciphers groups
        then runTLSSimple (clientParam', serverParam')
        else runTLSFailure (clientParam', serverParam') handshake handshake
  where
    groupGen :: Gen [Group]
    groupGen = sublistOf grps `suchThat` (not . null)
      where
        grps = [X25519, P256, P384, FFDHE2048, FFDHE3072, FFDHE4096]

    cipherGen :: Gen [Cipher]
    cipherGen = sublistOf ciphersuite_pfs_sha2_cbc `suchThat` (not . null)

    compat :: [Cipher] -> [Group] -> Bool
    compat [] _ = False
    compat _ [] = False
    compat ciphers groups =
        let mustdh = all (== CipherKeyExchange_DHE_RSA) $ map cipherKeyExchange ciphers
            mustec = all (/= CipherKeyExchange_DHE_RSA) $ map cipherKeyExchange ciphers
            havedh = any (`elem` [FFDHE2048, FFDHE3072, FFDHE4096]) groups
            haveec = any (`elem` [X25519, P256, P384]) groups
         in ((not mustdh || havedh) && (not mustec || haveec))

--------------------------------------------------------------

handshake13_downgrade :: (ClientParams, ServerParams) -> IO ()
handshake13_downgrade (cparam, sparam) = do
    versionForced <-
        generate $ elements (supportedVersions $ clientSupported cparam)
    let debug' = (serverDebug sparam){debugVersionForced = Just versionForced}
        sparam' = sparam{serverDebug = debug'}
        params = (cparam, sparam')
        downgraded =
            (isVersionEnabled TLS13 params && versionForced < TLS13)
                || (isVersionEnabled TLS12 params && versionForced < TLS12)
    if downgraded
        then runTLSFailure params handshake handshake
        else runTLSSimple params

-- RFC 9846 Section 6.1: an EOF without close_notify may be a truncation.
handshake_close_notify :: Bool -> (ClientParams, ServerParams) -> IO ()
handshake_close_notify sendBye params = do
    closed <- newIORef False
    let close be =
            be
                { backendRecv = \n -> do
                    c <- readIORef closed
                    if c then return "" else backendRecv be n
                }
    withPairContextWith (id, close) params $ \(cctx, sctx) -> do
        concurrently_ (handshake sctx) (handshake cctx)
        -- The transport is closed before 'recvData' starts to read.
        if sendBye
            then concurrently_ (bye cctx) $ recvData sctx `shouldReturn` ""
            else do
                writeIORef closed True
                recvData sctx `shouldReturn` ""
        closeNotifyReceived sctx `shouldReturn` sendBye

handshake_update_key :: (ClientParams, ServerParams) -> IO ()
handshake_update_key = runTLSSimpleKeyUpdate

--------------------------------------------------------------

handshake_hashsignatures
    :: ([SignatureScheme], [SignatureScheme]) -> IO ()
handshake_hashsignatures (clientHashSigs, serverHashSigs) = do
    tls13 <- generate arbitrary
    let version = if tls13 then TLS13 else TLS12
        ciphers =
            [ cipher_ECDHE_RSA_WITH_AES_256_GCM_SHA384
            , cipher_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
            , cipher13_AES_128_GCM_SHA256
            ]
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                ([version], [version])
                (ciphers, ciphers)
    let clientParam' =
            clientParam
                { clientSupported =
                    (clientSupported clientParam)
                        { supportedHashSignatures = clientHashSigs
                        }
                }
        serverParam' =
            serverParam
                { serverSupported =
                    (serverSupported serverParam)
                        { supportedHashSignatures = serverHashSigs
                        }
                }
        commonHashSigs = clientHashSigs `intersect` serverHashSigs
        shouldFail
            | tls13 = all incompatibleWithDefaultCurve commonHashSigs
            | otherwise = null commonHashSigs
    if shouldFail
        then runTLSFailure (clientParam', serverParam') handshake handshake
        else runTLSSimple (clientParam', serverParam')
  where
    -- The test credential's EC key is on P-256, so any ECDSA scheme but
    -- the one that names P-256 cannot be used with it.
    incompatibleWithDefaultCurve sc =
        sc `elem` ecdsaSchemes && sc /= ECDSA_SECP256R1_SHA256

handshake_ciphersuites :: ([Cipher], [Cipher]) -> IO ()
handshake_ciphersuites (clientCiphers, serverCiphers) = do
    tls13 <- generate arbitrary
    let version = if tls13 then TLS13 else TLS12
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                ([version], [version])
                (clientCiphers, serverCiphers)
    let adequate = cipherAllowedForVersion version
        shouldSucceed = any adequate (clientCiphers `intersect` serverCiphers)
    if shouldSucceed
        then runTLSSimple (clientParam, serverParam)
        else runTLSFailure (clientParam, serverParam) handshake handshake

--------------------------------------------------------------

handshake_groups :: GGP -> IO ()
handshake_groups (GGP clientGroups serverGroups) = do
    tls13 <- generate arbitrary
    let versions = if tls13 then [TLS13] else [TLS12]
        ciphers = ciphersuite_strong
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                (versions, versions)
                (ciphers, ciphers)
    denyCustom <- generate arbitrary
    let groupUsage =
            if denyCustom
                then GroupUsageUnsupported "custom group denied"
                else GroupUsageValid
        clientParam' =
            clientParam
                { clientSupported =
                    (clientSupported clientParam)
                        { supportedGroups = clientGroups
                        }
                , clientHooks =
                    (clientHooks clientParam)
                        { onCustomFFDHEGroup = \_ _ -> return groupUsage
                        }
                }
        serverParam' =
            serverParam
                { serverSupported =
                    (serverSupported serverParam)
                        { supportedGroups = serverGroups
                        , supportedGroupsTLS13 = [serverGroups]
                        }
                }
        commonGroups = clientGroups `intersect` serverGroups
        shouldFail = null commonGroups
        p minfo = isNothing (minfo >>= infoSupportedGroup) == null commonGroups
    if shouldFail
        then runTLSFailure (clientParam', serverParam') handshake handshake
        else runTLSPredicate (clientParam', serverParam') p

--------------------------------------------------------------

newtype SG = SG [Group] deriving (Show)

instance Arbitrary SG where
    arbitrary = SG <$> shuffle sigGroups
      where
        sigGroups = [P256, P521]

handshake_ec :: SG -> IO ()
handshake_ec (SG sigGroups) = do
    let versions = [TLS12]
        ciphers =
            [ cipher_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
            ]
        hashSignatures =
            [ ECDSA_SECP256R1_SHA256
            ]
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                (versions, versions)
                (ciphers, ciphers)
    clientGroups <- generate $ shuffle sigGroups
    clientHashSignatures <- generate $ sublistOf hashSignatures
    serverHashSignatures <- generate $ sublistOf hashSignatures
    credentials <- generate arbitraryCredentialsOfEachCurve
    let clientParam' =
            clientParam
                { clientSupported =
                    (clientSupported clientParam)
                        { supportedGroups = clientGroups
                        , supportedHashSignatures = clientHashSignatures
                        }
                }
        serverParam' =
            serverParam
                { serverSupported =
                    (serverSupported serverParam)
                        { supportedGroups = sigGroups
                        , supportedGroupsTLS13 = [sigGroups]
                        , supportedHashSignatures = serverHashSignatures
                        }
                , serverShared =
                    (serverShared serverParam)
                        { sharedCredentials = Credentials credentials
                        }
                }
        sigAlgs = clientHashSignatures `intersect` serverHashSignatures
        ecdsaDenied = not (any (`elem` ecdsaSchemes) sigAlgs)
    if ecdsaDenied
        then runTLSFailure (clientParam', serverParam') handshake handshake
        else runTLSSimple (clientParam', serverParam')

-- Tests ability to use or ignore client "signature_algorithms" extension when
-- choosing a server certificate.  Here peers allow DHE_RSA_AES128_SHA1 but
-- the server RSA certificate has a SHA-1 signature that the client does not
-- support.  Server may choose the DSA certificate only when cipher
-- DHE_DSA_AES128_SHA1 is allowed.  Otherwise it must fallback to the RSA
-- certificate.

data OC = OC [Cipher] [Cipher] deriving (Show)

instance Arbitrary OC where
    arbitrary = OC <$> sublistOf otherCiphers <*> sublistOf otherCiphers
      where
        otherCiphers =
            [ cipher_ECDHE_RSA_WITH_AES_256_GCM_SHA384
            , cipher_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            ]

handshake_cert_fallback_cipher :: OC -> IO ()
handshake_cert_fallback_cipher (OC clientCiphers serverCiphers) = do
    let clientVersions = [TLS12]
        serverVersions = [TLS12]
        commonCiphers = [cipher_ECDHE_RSA_WITH_AES_128_GCM_SHA256]
        hashSignatures = [RSA_PKCS1_SHA256, DSA_SHA1]
    chainRef <- newIORef Nothing
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                (clientVersions, serverVersions)
                (clientCiphers ++ commonCiphers, serverCiphers ++ commonCiphers)
    let clientParam' =
            clientParam
                { clientSupported =
                    (clientSupported clientParam)
                        { supportedHashSignatures = hashSignatures
                        }
                , clientHooks =
                    (clientHooks clientParam)
                        { onServerCertificate = \_ _ _ chain ->
                            writeIORef chainRef (Just chain) >> return []
                        }
                }
    runTLSSimple (clientParam', serverParam)
    serverChain <- readIORef chainRef
    isLeafRSA serverChain `shouldBe` True

-- Same as above but testing with supportedHashSignatures directly instead of
-- ciphers, and thus allowing TLS13.  Peers accept RSA with SHA-256 but the
-- server RSA certificate has a SHA-1 signature.  When Ed25519 is allowed by
-- both client and server, the Ed25519 certificate is selected.  Otherwise the
-- server fallbacks to RSA.
--
-- Note: SHA-1 is supposed to be disallowed in X.509 signatures with TLS13
-- unless client advertises explicit support.  Currently this is not enforced by
-- the library, which is useful to test this scenario.  SHA-1 could be replaced
-- by another algorithm.

data OHS = OHS [SignatureScheme] [SignatureScheme]
    deriving (Show)

instance Arbitrary OHS where
    arbitrary = OHS <$> sublistOf otherHS <*> sublistOf otherHS
      where
        otherHS = [ED25519]

handshake_cert_fallback_hs :: OHS -> IO ()
handshake_cert_fallback_hs (OHS clientHS serverHS) = do
    tls13 <- generate arbitrary
    let versions = if tls13 then [TLS13] else [TLS12]
        ciphers =
            [ cipher_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            , cipher_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            , cipher13_AES_128_GCM_SHA256
            ]
        commonHS =
            [ RSA_PKCS1_SHA256
            , RSA_PSS_RSAE_SHA256
            ]
    chainRef <- newIORef Nothing
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                (versions, versions)
                (ciphers, ciphers)
    let clientParam' =
            clientParam
                { clientSupported =
                    (clientSupported clientParam)
                        { supportedHashSignatures = commonHS ++ clientHS
                        }
                , clientHooks =
                    (clientHooks clientParam)
                        { onServerCertificate = \_ _ _ chain ->
                            writeIORef chainRef (Just chain) >> return []
                        }
                }
        serverParam' =
            serverParam
                { serverSupported =
                    (serverSupported serverParam)
                        { supportedHashSignatures = commonHS ++ serverHS
                        }
                }
        eddsaDisallowed =
            ED25519 `notElem` clientHS
                || ED25519 `notElem` serverHS
    runTLSSimple (clientParam', serverParam')
    serverChain <- readIORef chainRef
    isLeafRSA serverChain `shouldBe` eddsaDisallowed

--------------------------------------------------------------

handshake_server_key_usage :: [ExtKeyUsageFlag] -> IO ()
handshake_server_key_usage usageFlags = do
    tls13 <- generate arbitrary
    let versions = if tls13 then [TLS13] else [TLS12]
        ciphers = ciphersuite_all
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                (versions, versions)
                (ciphers, ciphers)
    cred <- generate $ arbitraryRSACredentialWithUsage usageFlags
    let serverParam' =
            serverParam
                { serverShared =
                    (serverShared serverParam)
                        { sharedCredentials = Credentials [cred]
                        }
                }
        shouldSucceed = KeyUsage_digitalSignature `elem` usageFlags
    if shouldSucceed
        then runTLSSimple (clientParam, serverParam')
        else runTLSFailure (clientParam, serverParam') handshake handshake

handshake_server_key_purpose :: Version -> ExtKeyUsagePurpose -> Bool -> IO ()
handshake_server_key_purpose version purpose shouldSucceed = do
    let cipher
            | version == TLS13 = cipher13_AES_128_GCM_SHA256
            | otherwise = cipher_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                ([version], [version])
                ([cipher], [cipher])
    cred <- generate $ arbitraryRSACredentialWithPurpose purpose
    let clientParam' =
            clientParam
                { clientHooks =
                    (clientHooks clientParam)
                        { onServerCertificate = \_ _ _ _ -> return []
                        }
                }
        serverParam' =
            serverParam
                { serverShared =
                    (serverShared serverParam)
                        { sharedCredentials = Credentials [cred]
                        }
                }
    if shouldSucceed
        then runTLSSimple (clientParam', serverParam')
        else runTLSFailure (clientParam', serverParam') handshake handshake

handshake_client_key_usage :: [ExtKeyUsageFlag] -> IO ()
handshake_client_key_usage usageFlags = do
    (clientParam, serverParam) <- generate arbitrary
    cred <- generate $ arbitraryRSACredentialWithUsage usageFlags
    let clientParam' =
            clientParam
                { clientHooks =
                    (clientHooks clientParam)
                        { onCertificateRequest = \_ -> return $ Just cred
                        }
                }
        serverParam' =
            serverParam
                { serverWantClientCert = True
                , serverHooks =
                    (serverHooks serverParam)
                        { onClientCertificate = \_ -> return CertificateUsageAccept
                        }
                }
        shouldSucceed = KeyUsage_digitalSignature `elem` usageFlags
    if shouldSucceed
        then runTLSSimple (clientParam', serverParam')
        else runTLSFailure (clientParam', serverParam') handshake handshake

-- The client offers a certificate restricted to server auth.
handshake_client_key_purpose :: [ExtKeyUsagePurpose] -> Bool -> IO ()
handshake_client_key_purpose purposes shouldSucceed = do
    (clientParam, serverParam) <- generate arbitrary
    cred <- generate $ arbitraryRSACredentialWithPurpose KeyUsagePurpose_ServerAuth
    let clientParam' =
            clientParam
                { clientHooks =
                    (clientHooks clientParam)
                        { onCertificateRequest = \_ -> return $ Just cred
                        }
                }
        serverParam' =
            serverParam
                { serverWantClientCert = True
                , serverHooks =
                    (serverHooks serverParam)
                        { onClientCertificate = \_ -> return CertificateUsageAccept
                        }
                , serverSupported =
                    (serverSupported serverParam)
                        { supportedClientCertificatePurposes = purposes
                        }
                }
    if shouldSucceed
        then runTLSSimple (clientParam', serverParam')
        else runTLSFailure (clientParam', serverParam') handshake handshake

--------------------------------------------------------------

handshake_client_auth :: (ClientParams, ServerParams) -> IO ()
handshake_client_auth (clientParam, serverParam) = do
    let clientVersions = supportedVersions $ clientSupported clientParam
        serverVersions = supportedVersions $ serverSupported serverParam
        version = maximum (clientVersions `intersect` serverVersions)
    cred <- generate (arbitraryClientCredential version)
    let clientParam' =
            clientParam
                { clientHooks =
                    (clientHooks clientParam)
                        { onCertificateRequest = \_ -> return $ Just cred
                        }
                }
        serverParam' =
            serverParam
                { serverWantClientCert = True
                , serverHooks =
                    (serverHooks serverParam)
                        { onClientCertificate = validateChain cred
                        }
                }
    runTLSSimple (clientParam', serverParam')
  where
    validateChain cred chain
        | chain == fst cred = return CertificateUsageAccept
        | otherwise = return (CertificateUsageReject CertificateRejectUnknownCA)

-- A client without a certificate answers CertificateRequest with an empty
-- Certificate and, in TLS 1.2, sends no CertificateVerify.  A server whose
-- hook accepts that must go on to ChangeCipherSpec rather than wait for a
-- CertificateVerify.
handshake_client_auth_empty :: Version -> IO ()
handshake_client_auth_empty version = do
    let cipher
            | version == TLS13 = cipher13_AES_128_GCM_SHA256
            | otherwise = cipher_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                ([version], [version])
                ([cipher], [cipher])
    let clientParam' =
            clientParam
                { clientHooks =
                    (clientHooks clientParam)
                        { onCertificateRequest = \_ -> return Nothing
                        }
                }
        serverParam' =
            serverParam
                { serverWantClientCert = True
                , serverHooks =
                    (serverHooks serverParam)
                        { onClientCertificate = acceptEmpty
                        }
                }
    runTLSSimple (clientParam', serverParam')
  where
    acceptEmpty chain
        | isNullCertificateChain chain = return CertificateUsageAccept
        | otherwise = return (CertificateUsageReject CertificateRejectUnknownCA)

-- RFC 5246 Section 7.4.6: a client asked for a certificate sends the
-- message even when it has none.  Here it is cut out on the wire; the
-- Finished no longer matches, but the server must stop before that.
handshake12_client_cert_omitted :: IO ()
handshake12_client_cert_omitted = do
    let cipher = cipher_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                ([TLS12], [TLS12])
                ([cipher], [cipher])
    let clientParam' =
            clientParam
                { clientHooks =
                    (clientHooks clientParam)
                        { onCertificateRequest = \_ -> return Nothing
                        }
                }
        serverParam' =
            serverParam
                { serverWantClientCert = True
                , serverHooks =
                    (serverHooks serverParam)
                        { onClientCertificate = \_ -> return CertificateUsageAccept
                        }
                }
    ccsSent <- newIORef False
    let params = (clientParam', serverParam')
    withPairContextWith (dropHandshake12 11 ccsSent, id) params $
        \(cctx, sctx) ->
            concurrently_
                (handshake sctx `shouldThrow` rejectedAsUnexpected)
                (void (E.try (handshake cctx) :: IO (Either E.SomeException ())))

-- A TLS 1.2 client needs the server's Certificate for every key exchange
-- it implements, and ServerKeyExchange for (EC)DHE.  One of them is cut
-- out on the wire, and the client must say so rather than fail later.
handshake12_server_message_omitted :: Word8 -> IO ()
handshake12_server_message_omitted typ = do
    let cipher = cipher_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                ([TLS12], [TLS12])
                ([cipher], [cipher])
    ccsSent <- newIORef False
    withPairContextWith (id, dropHandshake12 typ ccsSent) (clientParam, serverParam) $
        \(cctx, sctx) ->
            concurrently_
                (void (E.try (handshake sctx) :: IO (Either E.SomeException ())))
                (handshake cctx `shouldThrow` rejectedAsUnexpected)

-- | Cut the handshake messages of a type out of what a TLS 1.2 peer sends
-- in clear, that is, before its ChangeCipherSpec.
dropHandshake12 :: Word8 -> IORef Bool -> Backend -> Backend
dropHandshake12 typ = mapHandshake12 $ \m -> if B.head m == typ then "" else m

-- | Change each handshake message, header included, that a TLS 1.2 peer
-- sends in clear.
mapHandshake12
    :: (B.ByteString -> B.ByteString) -> IORef Bool -> Backend -> Backend
mapHandshake12 f ccsSent be =
    be
        { backendSend = \bs -> do
            done <- readIORef ccsSent
            when (B.take 1 bs == B.singleton 20) $ writeIORef ccsSent True
            backendSend be $ if done then bs else stripRecords bs
        }
  where
    stripRecords bs
        | B.length bs < 5 = bs
        | otherwise =
            let len = fromIntegral (B.index bs 3) * 256 + fromIntegral (B.index bs 4)
                (body, rest) = B.splitAt len $ B.drop 5 bs
                body'
                    | B.head bs == 22 = stripMessages body
                    | otherwise = body
                len' = B.length body'
                hdr = B.take 3 bs <> B.pack [fromIntegral (len' `div` 256), fromIntegral len']
             in (if B.null body' then "" else hdr <> body') <> stripRecords rest
    stripMessages m
        | B.length m < 4 = m
        | otherwise =
            let len =
                    fromIntegral (B.index m 1) * 65536
                        + fromIntegral (B.index m 2) * 256
                        + fromIntegral (B.index m 3)
                (msg, rest) = B.splitAt (4 + len) m
             in f msg <> stripMessages rest

-- A Certificate message whose lengths are right but whose certificate is
-- not DER is answered with bad_certificate, not decode_error.  The server's
-- certificate is zeroed on the wire, or replaced with an empty one.
handshake12_corrupt_certificate :: Bool -> IO ()
handshake12_corrupt_certificate empty = do
    let cipher = cipher_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                ([TLS12], [TLS12])
                ([cipher], [cipher])
    ccsSent <- newIORef False
    let corrupt m
            | B.head m == 11 =
                let certLen =
                        fromIntegral (B.index m 7) * 65536
                            + fromIntegral (B.index m 8) * 256
                            + fromIntegral (B.index m 9)
                    (hdr, rest) = B.splitAt 10 m
                    -- The ASN.1Cert vector has at least one byte.
                    emptyCert = B.pack [11, 0, 0, 6, 0, 0, 3, 0, 0, 0]
                 in if empty
                        then emptyCert
                        else hdr <> B.replicate certLen 0 <> B.drop certLen rest
            | otherwise = m
    withPairContextWith
        (id, mapHandshake12 corrupt ccsSent)
        (clientParam, serverParam) $
        \(cctx, sctx) ->
            concurrently_
                (void (E.try (handshake sctx) :: IO (Either E.SomeException ())))
                (handshake cctx `shouldThrow` alertOf expected)
  where
    expected = if empty then DecodeError else BadCertificate
    alertOf ad (HandshakeFailed err) = errorToAlertDescription err == ad
    alertOf _ _ = False

-- In TLS 1.2 a client certificate with an Ed25519 or Ed448 key is asked
-- for with ecdsa_sign (RFC 8422 Section 3.1).  The Ed25519 and Ed448
-- certificate types of this library are synthetic and have no code point,
-- so they must not reach the wire.
handshake12_cert_request_types :: IO ()
handshake12_cert_request_types = do
    let cipher = cipher_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                ([TLS12], [TLS12])
                ([cipher], [cipher])
    ref <- newIORef Nothing
    let clientParam' =
            clientParam
                { clientHooks =
                    (clientHooks clientParam)
                        { onCertificateRequest = \_ -> return Nothing
                        }
                }
        serverParam' =
            serverParam
                { serverWantClientCert = True
                , serverSupported =
                    (serverSupported serverParam)
                        { supportedHashSignatures =
                            supportedHashSignatures defaultSupported
                        }
                , serverHooks =
                    (serverHooks serverParam)
                        { onClientCertificate = \_ -> return CertificateUsageAccept
                        }
                }
        record hs@(CertRequest certTypes _ _) = writeIORef ref (Just certTypes) >> return hs
        record hs = return hs
    withPairContextWith (id, id) (clientParam', serverParam') $ \(cctx, sctx) -> do
        contextHookSetHandshakeRecv cctx record
        concurrently_ (handshake sctx) (handshake cctx)
    mtypes <- readIORef ref
    case mtypes of
        Nothing -> expectationFailure "no CertificateRequest received"
        Just certTypes -> do
            certTypes `shouldSatisfy` all (`elem` defined)
            certTypes `shouldContain` [CertificateType_ECDSA_Sign]
  where
    defined =
        [ CertificateType_RSA_Sign
        , CertificateType_DSA_Sign
        , CertificateType_ECDSA_Sign
        ]

-- RFC 5246 Section 7.4.8: a TLS 1.2 CertificateVerify algorithm for
-- another type of key than the certificate's has a field that is
-- incorrect, an illegal_parameter, even when onUnverifiedClientCert would
-- accept a signature that does not verify.  One for an RSA key that still
-- does not fit it, RSASSA-PSS for an rsaEncryption key, is a signature
-- that does not verify, a decrypt_error.  The client signs with an
-- rsaEncryption key and the server reads the given algorithm.
handshake12_client_cert_verify_sigalg
    :: SignatureScheme -> Selector TLSException -> IO ()
handshake12_client_cert_verify_sigalg alg rejected = do
    let cipher = cipher_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                ([TLS12], [TLS12])
                ([cipher], [cipher])
    cred <- generate $ arbitraryRSACredentialWithPurpose KeyUsagePurpose_ClientAuth
    let clientParam' =
            clientParam
                { clientHooks =
                    (clientHooks clientParam)
                        { onCertificateRequest = \_ -> return $ Just cred
                        }
                }
        acceptUnverified = alg == ECDSA_SECP256R1_SHA256
        serverParam' =
            serverParam
                { serverWantClientCert = True
                , serverHooks =
                    (serverHooks serverParam)
                        { onClientCertificate = \_ -> return CertificateUsageAccept
                        , onUnverifiedClientCert = return acceptUnverified
                        }
                }
        unfit (CertVerify (DigitallySigned _ sig)) =
            pure $ CertVerify (DigitallySigned alg sig)
        unfit hs = pure hs
    r <- timeout 10000000 $
        withPairContextWith (id, id) (clientParam', serverParam') $ \(cctx, sctx) -> do
            contextHookSetHandshakeRecv sctx unfit
            concurrently_
                (handshake sctx `shouldThrow` rejected)
                (void (E.try (handshake cctx) :: IO (Either TLSException ())))
    r `shouldSatisfy` isJust

-- The same for the signature of ServerKeyExchange, which the client used to
-- answer with an ErrorCall and internal_error.
handshake12_server_key_xchg_sigalg
    :: SignatureScheme -> Selector TLSException -> IO ()
handshake12_server_key_xchg_sigalg alg rejected = do
    let cipher = cipher_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                ([TLS12], [TLS12])
                ([cipher], [cipher])
    let code = fromSignatureScheme alg
        unfit (ServerKeyXchg (SKX_ECDHE_RSA params (DigitallySigned _ sig))) =
            pure $ ServerKeyXchg (SKX_ECDHE_RSA params (DigitallySigned alg sig))
        -- Arriving with ServerHello, it is decoded before the cipher is
        -- known: curve type and group, the point, then the algorithm.
        unfit (ServerKeyXchg (SKX_Unparsed bs)) =
            let off = 4 + fromIntegral (B.index bs 3)
             in pure $
                    ServerKeyXchg $
                        SKX_Unparsed $
                            B.take off bs
                                <> B.pack [fromIntegral (code `shiftR` 8), fromIntegral code]
                                <> B.drop (off + 2) bs
        unfit hs = pure hs
    r <- timeout 10000000 $
        withPairContextWith (id, id) (clientParam, serverParam) $ \(cctx, sctx) -> do
            contextHookSetHandshakeRecv cctx unfit
            concurrently_
                (void (E.try (handshake sctx) :: IO (Either TLSException ())))
                (handshake cctx `shouldThrow` rejected)
    r `shouldSatisfy` isJust

-- ecdsa_sha224 is a combination TLS 1.2 allows and this library does not
-- implement.  Configured on both sides, it must not be chosen and then fail
-- to sign with an ErrorCall; the handshake fails with an alert instead.
handshake12_unimplemented_sigalg :: IO ()
handshake12_unimplemented_sigalg = do
    let cipher = cipher_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        sha224 = defaultSupported{supportedHashSignatures = [ECDSA_SHA224]}
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                ([TLS12], [TLS12])
                ([cipher], [cipher])
    creds <- generate arbitraryCredentialsOfEachType
    cred : _ <- return [c | c@(_, PrivKeyEC _) <- creds]
    let clientParam' =
            clientParam
                { clientSupported =
                    sha224{supportedCiphers = [cipher], supportedVersions = [TLS12]}
                }
        serverParam' =
            serverParam
                { serverSupported =
                    sha224{supportedCiphers = [cipher], supportedVersions = [TLS12]}
                , serverShared =
                    (serverShared serverParam){sharedCredentials = Credentials [cred]}
                }
    r <- timeout 10000000 $
        withPairContextWith (id, id) (clientParam', serverParam') $ \(cctx, sctx) ->
            concurrently_
                (handshake sctx `shouldThrow` rejectedAsHandshakeFailure)
                (void (E.try (handshake cctx) :: IO (Either TLSException ())))
    r `shouldSatisfy` isJust

-- A 1024-bit RSA key is shorter than the default supportedMinRSAKeySize.  It
-- is refused in the server's certificate or, with True, in the client's; a
-- lower bound lets it through.
handshake_short_rsa_key :: Bool -> IO ()
handshake_short_rsa_key clientSide = handshake_rsa_key_size clientSide id lower
  where
    lower sup = sup{supportedMinRSAKeySize = 1024}

-- The same key is longer than an upper bound of 512 bits; no upper bound lets
-- it through.
handshake_long_rsa_key :: Bool -> IO ()
handshake_long_rsa_key clientSide =
    handshake_rsa_key_size clientSide (bounds 512) (bounds 0)
  where
    bounds n sup = sup{supportedMinRSAKeySize = 0, supportedMaxRSAKeySize = n}

-- A 1024-bit RSA key in the server's certificate or, with True, in the
-- client's is refused with the first change of the verifier's 'Supported',
-- and accepted with the second.
handshake_rsa_key_size
    :: Bool -> (Supported -> Supported) -> (Supported -> Supported) -> IO ()
handshake_rsa_key_size clientSide refusing accepting = do
    let cipher = cipher_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        (pub, priv) = rsaParams
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                ([TLS12], [TLS12])
                ([cipher], [cipher])
    cert <- generate $ arbitraryX509WithKey (PubKeyRSA pub, ())
    let key = (CertificateChain [cert], PrivKeyRSA priv)
        params change
            | clientSide =
                ( clientParam
                    { clientHooks =
                        (clientHooks clientParam)
                            { onCertificateRequest = \_ -> return $ Just key
                            }
                    }
                , serverParam
                    { serverSupported = change (serverSupported serverParam)
                    , serverWantClientCert = True
                    , serverHooks =
                        (serverHooks serverParam)
                            { onClientCertificate = \_ -> return CertificateUsageAccept
                            }
                    }
                )
            | otherwise =
                ( clientParam{clientSupported = change (clientSupported clientParam)}
                , serverParam
                    { serverShared =
                        (serverShared serverParam){sharedCredentials = Credentials [key]}
                    }
                )
    withPairContextWith (id, id) (params refusing) $ \(cctx, sctx) ->
        if clientSide
            then
                concurrently_
                    (handshake sctx `shouldThrow` rejectedAsBadCertificate)
                    (void (E.try (handshake cctx) :: IO (Either TLSException ())))
            else
                concurrently_
                    (void (E.try (handshake sctx) :: IO (Either TLSException ())))
                    (handshake cctx `shouldThrow` rejectedAsBadCertificate)
    runTLSSimple (params accepting)
  where
    rejectedAsBadCertificate (HandshakeFailed (Error_Protocol _ BadCertificate)) = True
    rejectedAsBadCertificate _ = False

-- A TLS 1.2 server sends DH parameters of its own, outside the client's
-- supportedGroups.  The client refuses a prime outside supportedMinDHKeySize
-- and supportedMaxDHKeySize, whether or not it is one.  By default one of
-- 1024 or 8194 bits is refused, but ffdhe2048 and ffdhe8192 are not; with an
-- upper bound of 4096 ffdhe8192 is refused too, and with 0 for either bound
-- nothing on that side is.
handshake_dh_prime_size :: IO ()
handshake_dh_prime_size = do
    let cipher = cipher_DHE_RSA_WITH_AES_128_GCM_SHA256
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                ([TLS12], [TLS12])
                ([cipher], [cipher])
    -- 2 has the order 2n modulo 2^n + 1, so its public key was 1 or p - 1
    -- once in about n handshakes.  5 has no such small order.
    let small = DH.Params (2 ^ (1023 :: Int) + 1) 5 1024
        large = DH.Params (2 ^ (8193 :: Int) + 1) 5 8194
        params (minBits, maxBits) dh =
            ( clientParam
                { clientSupported =
                    (clientSupported clientParam)
                        { supportedGroups = [X25519]
                        , supportedMinDHKeySize = minBits
                        , supportedMaxDHKeySize = maxBits
                        }
                }
            , serverParam{serverDHEParams = Just dh}
            )
        refused ad bounds dh =
            withPairContextWith (id, id) (params bounds dh) $ \(cctx, sctx) ->
                concurrently_
                    (void (E.try (handshake sctx) :: IO (Either TLSException ())))
                    (handshake cctx `shouldThrow` refusedFor ad "DH prime")
        defaults = (2048, 8192)
    refused InsufficientSecurity defaults small
    refused HandshakeFailure defaults large
    runTLSSimple (params defaults ffdhe2048)
    runTLSSimple (params defaults ffdhe8192)
    refused HandshakeFailure (2048, 4096) ffdhe8192
    runTLSSimple (params (0, 8192) small)
    runTLSSimple (params (2048, 0) large)

-- No certificate is exchanged on resumption; the server tells the leaf the
-- session kept from the full handshake.
handshake_client_cert_on_resumption :: Version -> IO ()
handshake_client_cert_on_resumption version = do
    let cipher
            | version == TLS13 = cipher13_AES_128_GCM_SHA256
            | otherwise = cipher_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                ([version], [version])
                ([cipher], [cipher])
    cred@(CertificateChain (leaf : _), _) <-
        generate $ arbitraryRSACredentialWithPurpose KeyUsagePurpose_ClientAuth
    -- one group, so that no HelloRetryRequest comes in the way
    let x25519 sup = sup{supportedGroups = [X25519], supportedGroupsTLS13 = [[X25519]]}
        params0 =
            ( clientParam
                { clientSupported = x25519 (clientSupported clientParam)
                , clientHooks =
                    (clientHooks clientParam)
                        { onCertificateRequest = \_ -> return $ Just cred
                        }
                }
            , serverParam
                { serverWantClientCert = True
                , serverSupported = x25519 (serverSupported serverParam)
                , serverHooks =
                    (serverHooks serverParam)
                        { onClientCertificate = \_ -> return CertificateUsageAccept
                        }
                }
            )
    sessionRefs <- twoSessionRefs
    let params = setPairParamsSessionManagers (twoSessionManagers sessionRefs) params0
    if version == TLS13
        then runTLSSimple13 params FullHandshake
        else runTLSSimple params
    sessionParams <- readClientSessionRef sessionRefs
    expectJust "session param should be Just" sessionParams
    ref <- newIORef Nothing
    let params2 = setPairParamsSessionResuming (fromJust sessionParams) params
    withPairContextWith (id, id) params2 $ \(cctx, sctx) -> do
        concurrently_ (handshake sctx) (handshake cctx)
        info <- contextGetInformation sctx
        chain <- getClientCertificateChain sctx
        writeIORef ref $ Just (info, chain)
    Just (info, chain) <- readIORef ref
    -- it was a resumption indeed
    let resumed i
            | version == TLS13 = infoTLS13HandshakeMode i == Just PreSharedKey
            | otherwise = infoTLS12Resumption i
    info `shouldSatisfy` maybe False resumed
    chain `shouldBe` Just (CertificateChain [leaf])

-- The exception names the validation failures and the leaf, and debugError
-- gets every certificate of the chain in PEM.
handshake_certificate_rejection_details :: IO ()
handshake_certificate_rejection_details = do
    (clientParam, serverParam) <- generate arbitraryPairParams13
    logRef <- newIORef []
    chainRef <- newIORef Nothing
    let clientParam' =
            clientParam
                { clientHooks =
                    (clientHooks clientParam)
                        { onServerCertificate = \_ _ _ chain ->
                            writeIORef chainRef (Just chain) >> return [UnknownCA]
                        }
                , clientDebug =
                    (clientDebug clientParam)
                        { debugError = \msg -> modifyIORef logRef (msg :)
                        }
                }
    withPairContextWith (id, id) (clientParam', serverParam) $ \(cctx, sctx) ->
        concurrently_
            (void (E.try (handshake sctx) :: IO (Either TLSException ())))
            (handshake cctx `shouldThrow` rejectedWithDetails)
    Just (CertificateChain certs) <- readIORef chainRef
    logs <- readIORef logRef
    let begin = "-----BEGIN CERTIFICATE-----"
        pems = sum [length (filter (== begin) (lines l)) | l <- logs]
    pems `shouldBe` length certs
  where
    rejectedWithDetails (HandshakeFailed (Error_Protocol msg UnknownCa)) =
        "[UnknownCA]" `isInfixOf` msg && "subject: " `isInfixOf` msg
    rejectedWithDetails _ = False

-- The client prefers the first cipher and the server the second.  The
-- server's order wins unless supportedClientCipherOrder is set.
handshake_client_cipher_order :: Version -> Cipher -> Cipher -> IO ()
handshake_client_cipher_order version first second = do
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                ([version], [version])
                ([first, second], [second, first])
    let run clientOrder = do
            ref <- newIORef Nothing
            let serverParam' =
                    serverParam
                        { serverSupported =
                            (serverSupported serverParam)
                                { supportedClientCipherOrder = clientOrder
                                }
                        }
            withPairContextWith (id, id) (clientParam, serverParam') $ \(cctx, sctx) -> do
                concurrently_ (handshake sctx) (handshake cctx)
                contextGetInformation sctx >>= writeIORef ref
            fmap (cipherID . infoCipher) <$> readIORef ref
    run False `shouldReturn` Just (cipherID second)
    run True `shouldReturn` Just (cipherID first)

-- Both sides report the same schemes: the server's signature always, and the
-- client's CertificateVerify only when it sends a certificate.
handshake_info_signature_schemes :: Version -> IO ()
handshake_info_signature_schemes version = do
    let cipher
            | version == TLS13 = cipher13_AES_128_GCM_SHA256
            | otherwise = cipher_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                ([version], [version])
                ([cipher], [cipher])
    cred <- generate $ arbitraryRSACredentialWithPurpose KeyUsagePurpose_ClientAuth
    let withCert send =
            ( clientParam
                { clientHooks =
                    (clientHooks clientParam)
                        { onCertificateRequest = \_ -> return $ if send then Just cred else Nothing
                        }
                }
            , serverParam
                { serverWantClientCert = True
                , serverHooks =
                    (serverHooks serverParam)
                        { onClientCertificate = \_ -> return CertificateUsageAccept
                        }
                }
            )
        run params = do
            ref <- newIORef Nothing
            withPairContextWith (id, id) params $ \(cctx, sctx) -> do
                concurrently_ (handshake sctx) (handshake cctx)
                ci <- contextGetInformation cctx
                si <- contextGetInformation sctx
                writeIORef ref $ Just (ci, si)
            fromJust <$> readIORef ref
        schemes i = (infoServerSignatureScheme =<< i, infoClientSignatureScheme =<< i)
    (ci, si) <- run (withCert True)
    schemes ci `shouldBe` schemes si
    schemes ci `shouldSatisfy` \(sv, cl) -> isJust sv && isJust cl
    (ci', si') <- run (withCert False)
    schemes ci' `shouldBe` schemes si'
    schemes ci' `shouldSatisfy` \(sv, cl) -> isJust sv && isNothing cl

-- A DER ECDSA signature that does not decode is a signature that does not
-- verify, a decrypt_error.  The client's TLS 1.3 CertificateVerify
-- signature is replaced on its way to the server with one that the ASN.1
-- library used to throw on, which ended the handshake with internal_error.
handshake13_client_cert_verify_malformed_ecdsa
    :: (B.ByteString -> B.ByteString) -> IO ()
handshake13_client_cert_verify_malformed_ecdsa corrupt = do
    let cipher = cipher13_AES_128_GCM_SHA256
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                ([TLS13], [TLS13])
                ([cipher], [cipher])
    creds <- generate arbitraryCredentialsOfEachType
    cred : _ <- return [c | c@(_, PrivKeyEC _) <- creds]
    let clientParam' =
            clientParam
                { clientHooks =
                    (clientHooks clientParam)
                        { onCertificateRequest = \_ -> return $ Just cred
                        }
                }
        serverParam' =
            serverParam
                { serverWantClientCert = True
                , serverHooks =
                    (serverHooks serverParam)
                        { onClientCertificate = \_ -> return CertificateUsageAccept
                        }
                }
        malform (CertVerify13 (DigitallySigned alg sig)) =
            pure $ CertVerify13 (DigitallySigned alg (corrupt sig))
        malform hs = pure hs
    r <- timeout 10000000 $
        withPairContextWith (id, id) (clientParam', serverParam') $ \(cctx, sctx) -> do
            contextHookSetHandshake13Recv sctx malform
            concurrently_
                ((handshake sctx >> recvData sctx) `shouldThrow` rejectedAsDecryptError)
                ( void
                    (E.try (handshake cctx >> recvData cctx) :: IO (Either TLSException B.ByteString))
                )
    r `shouldSatisfy` isJust

rejectedAsDecryptError :: TLSException -> Bool
rejectedAsDecryptError (HandshakeFailed (Error_Protocol _ DecryptError)) = True
rejectedAsDecryptError _ = False

-- RFC 8446 Section 6.2: a CertificateVerify whose algorithm may not be used
-- with the certificate's key has a field that is incorrect, which is an
-- illegal_parameter; decrypt_error is for a signature that does not verify.
-- The client signs with RSA-PSS for an rsaEncryption key and the server
-- reads the algorithm as rsa_pss_pss_sha256, which needs an RSASSA-PSS key.
handshake13_client_cert_verify_unfit_sigalg :: IO ()
handshake13_client_cert_verify_unfit_sigalg = do
    let cipher = cipher13_AES_128_GCM_SHA256
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                ([TLS13], [TLS13])
                ([cipher], [cipher])
    cred <- generate $ arbitraryRSACredentialWithPurpose KeyUsagePurpose_ClientAuth
    let clientParam' =
            clientParam
                { clientHooks =
                    (clientHooks clientParam)
                        { onCertificateRequest = \_ -> return $ Just cred
                        }
                }
        serverParam' =
            serverParam
                { serverWantClientCert = True
                , serverHooks =
                    (serverHooks serverParam)
                        { onClientCertificate = \_ -> return CertificateUsageAccept
                        }
                }
        unfit (CertVerify13 (DigitallySigned _ sig)) =
            pure $
                CertVerify13 (DigitallySigned RSA_PSS_PSS_SHA256 sig)
        unfit hs = pure hs
    r <- timeout 10000000 $
        withPairContextWith (id, id) (clientParam', serverParam') $ \(cctx, sctx) -> do
            contextHookSetHandshake13Recv sctx unfit
            concurrently_
                ((handshake sctx >> recvData sctx) `shouldThrow` rejectedAsIllegalParameter)
                ( void
                    (E.try (handshake cctx >> recvData cctx) :: IO (Either TLSException B.ByteString))
                )
    r `shouldSatisfy` isJust

rejectedAsIllegalParameter :: TLSException -> Bool
rejectedAsIllegalParameter (HandshakeFailed (Error_Protocol _ IllegalParameter)) = True
rejectedAsIllegalParameter (Terminated _ _ (Error_Protocol _ IllegalParameter)) = True
rejectedAsIllegalParameter _ = False

-- A server that receives a ClientHello whose legacy_version is higher than
-- its own, without supported_versions, negotiates the highest version it
-- supports (RFC 5246 Appendix E.1, RFC 9846 Section 4.3.1).  The
-- ClientHello's legacy_version is raised on its way to the server, and the
-- handshake must still reach the version both sides support.
handshake_high_legacy_version :: Version -> Version -> IO ()
handshake_high_legacy_version version legacy = do
    let cipher
            | version == TLS13 = cipher13_AES_128_GCM_SHA256
            | otherwise = cipher_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                ([version], [version])
                ([cipher], [cipher])
    let raise (ClientHello ch) = pure $ ClientHello ch{chVersion = legacy}
        raise hs = pure hs
    withPairContextWith (id, id) (clientParam, serverParam) $ \(cctx, sctx) -> do
        contextHookSetHandshakeRecv sctx raise
        concurrently_ (handshake sctx) (handshake cctx)
        info <- contextGetInformation sctx
        (infoVersion <$> info) `shouldBe` Just version

-- RFC 8422 Section 5.1.2: ec_point_format_list is <1..2^8-1>, and a
-- client naming one of its curves in supported_groups must offer the
-- uncompressed format.  The ClientHello's ec_point_formats is replaced
-- on its way to the server, which must refuse it.
handshake12_ec_point_formats
    :: B.ByteString -> Selector TLSException -> IO ()
handshake12_ec_point_formats formats rejected = do
    CSP12 (cparams, sparams) <- generate arbitrary
    let cparams' =
            cparams
                { clientSupported =
                    (clientSupported cparams){supportedGroups = [X25519]}
                }
        sparams' =
            sparams
                { serverSupported =
                    (serverSupported sparams){supportedGroups = [X25519]}
                }
        replace (ClientHello ch) =
            pure $
                ClientHello
                    ch
                        { chExtensions =
                            filter
                                (\(ExtensionRaw eid _) -> eid /= EID_EcPointFormats)
                                (chExtensions ch)
                                ++ [ExtensionRaw EID_EcPointFormats formats]
                        }
        replace hs = pure hs
    r <- timeout 10000000 $
        withPairContextWith (id, id) (cparams', sparams') $ \(cctx, sctx) -> do
            contextHookSetHandshakeRecv sctx replace
            concurrently_
                (handshake sctx `shouldThrow` rejected)
                (void (E.try (handshake cctx) :: IO (Either TLSException ())))
    r `shouldSatisfy` isJust

rejectedAsDecodeError :: TLSException -> Bool
rejectedAsDecodeError (HandshakeFailed (Error_Protocol _ DecodeError)) = True
rejectedAsDecodeError _ = False

-- RFC 8449 Section 4: a record size limit binds the peer only when the
-- extension is negotiated.  Only one side sets limitRecordSize, so the
-- extension is not negotiated, and a record of 2^14 octets from the other
-- side must be received rather than refused with record_overflow.
record_size_limit_unnegotiated :: Version -> Bool -> IO ()
record_size_limit_unnegotiated version clientLimited = do
    let cipher
            | version == TLS13 = cipher13_AES_128_GCM_SHA256
            | otherwise = cipher_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                ([version], [version])
                ([cipher], [cipher])
    let limited shared = shared{sharedLimit = (sharedLimit shared){limitRecordSize = Just 1024}}
        clientParam'
            | clientLimited = clientParam{clientShared = limited $ clientShared clientParam}
            | otherwise = clientParam
        serverParam'
            | clientLimited = serverParam
            | otherwise = serverParam{serverShared = limited $ serverShared serverParam}
        payload = B.replicate 16384 0x61
        send ctx = handshake ctx >> sendData ctx (L.fromStrict payload)
    received <- newIORef B.empty
    let recv ctx = do
            handshake ctx
            let loop acc
                    | B.length acc >= B.length payload = writeIORef received acc
                    | otherwise = recvData ctx >>= \bs -> loop (acc <> bs)
            loop B.empty
    r <- timeout 10000000 $
        withPairContextWith (id, id) (clientParam', serverParam') $ \(cctx, sctx) ->
            if clientLimited
                then concurrently_ (send sctx) (recv cctx)
                else concurrently_ (recv sctx) (send cctx)
    r `shouldSatisfy` isJust
    readIORef received `shouldReturn` payload

-- RFC 8449 Section 4: with record_size_limit negotiated, each side keeps
-- to the other's limit.  Both sides set limitRecordSize, which a TLS 1.3
-- server returns in EncryptedExtensions, and 2^14 octets sent by one side
-- must reach the other in records within its limit.
record_size_limit_negotiated :: Version -> Bool -> IO ()
record_size_limit_negotiated version serverSends = do
    let cipher
            | version == TLS13 = cipher13_AES_128_GCM_SHA256
            | otherwise = cipher_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                ([version], [version])
                ([cipher], [cipher])
    let limited shared = shared{sharedLimit = (sharedLimit shared){limitRecordSize = Just 1024}}
        clientParam' = clientParam{clientShared = limited $ clientShared clientParam}
        serverParam' = serverParam{serverShared = limited $ serverShared serverParam}
        payload = B.replicate 16384 0x61
        send ctx = handshake ctx >> sendData ctx (L.fromStrict payload)
    received <- newIORef B.empty
    let recv ctx = do
            handshake ctx
            let loop acc
                    | B.length acc >= B.length payload = writeIORef received acc
                    | otherwise = recvData ctx >>= \bs -> loop (acc <> bs)
            loop B.empty
    r <- timeout 10000000 $
        withPairContextWith (id, id) (clientParam', serverParam') $ \(cctx, sctx) ->
            if serverSends
                then concurrently_ (send sctx) (recv cctx)
                else concurrently_ (recv sctx) (send cctx)
    r `shouldSatisfy` isJust
    readIORef received `shouldReturn` payload

handshake_client_auth_fail :: (ClientParams, ServerParams) -> IO ()
handshake_client_auth_fail (clientParam, serverParam) = do
    let clientVersions = supportedVersions $ clientSupported clientParam
        serverVersions = supportedVersions $ serverSupported serverParam
        version = maximum (clientVersions `intersect` serverVersions)
    cred <- generate (arbitraryClientCredential version)
    let clientParam' =
            clientParam
                { clientHooks =
                    (clientHooks clientParam)
                        { onCertificateRequest = \_ -> return $ Just cred
                        }
                }
        serverParam' =
            serverParam
                { serverWantClientCert = True
                , serverHooks =
                    (serverHooks serverParam)
                        { onClientCertificate = validateChain cred
                        }
                }
    runTLSFailure (clientParam', serverParam') handshake handshake
  where
    validateChain _ _ = return (CertificateUsageReject CertificateRejectUnknownCA)

-- The rejection arrives after the client has stopped waiting for it, so
-- the client's handshake succeeds and the next receive gets the alert.
handshake13_client_auth_late_fail :: IO ()
handshake13_client_auth_late_fail = do
    let cipher = cipher13_AES_128_GCM_SHA256
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                ([TLS13], [TLS13])
                ([cipher], [cipher])
    cred <- generate $ arbitraryClientCredential TLS13
    let clientParam' =
            clientParam
                { clientHooks =
                    (clientHooks clientParam)
                        { onCertificateRequest = \_ -> return $ Just cred
                        }
                }
        serverParam' =
            serverParam
                { serverWantClientCert = True
                , serverHooks =
                    (serverHooks serverParam)
                        { onClientCertificate = \_ -> do
                            threadDelay 300000
                            return (CertificateUsageReject CertificateRejectUnknownCA)
                        }
                }
    withPairContext (clientParam', serverParam') $ \(cCtx, sCtx) ->
        withAsync (E.try (handshake sCtx) :: IO (Either TLSException ())) $ \_ -> do
            timeout 5000000 (handshake cCtx) `shouldReturn` Just ()
            r <- timeout 5000000 $ E.try $ recvData cCtx
            case r of
                Just (Left (Terminated _ _ (Error_Protocol _ UnknownCa))) -> return ()
                _ -> expectationFailure $ "unexpected: " ++ show r

--------------------------------------------------------------

handshake_ems :: (EMSMode, EMSMode) -> IO ()
handshake_ems (cems, sems) = do
    params <- generate arbitrary
    let params' = setEMSMode (cems, sems) params
        version = getConnectVersion params'
        emsVersion = version >= TLS10 && version <= TLS12
        use = cems /= NoEMS && sems /= NoEMS
        require = cems == RequireEMS || sems == RequireEMS
        p info = infoExtendedMainSecret info == (emsVersion && use)
    if emsVersion && require && not use
        then runTLSFailure params' handshake handshake
        else runTLSPredicate params' (maybe False p)

newtype CompatEMS = CompatEMS (EMSMode, EMSMode) deriving (Show)

instance Arbitrary CompatEMS where
    arbitrary = CompatEMS <$> (arbitrary `suchThat` compatible)
      where
        compatible (NoEMS, RequireEMS) = False
        compatible (RequireEMS, NoEMS) = False
        compatible _ = True

handshake_resumption_ems :: (CompatEMS, CompatEMS) -> IO ()
handshake_resumption_ems (CompatEMS ems, CompatEMS ems2) = do
    sessionRefs <- twoSessionRefs
    let sessionManagers = twoSessionManagers sessionRefs

    plainParams <- generate arbitrary
    let params =
            setEMSMode ems $
                setPairParamsSessionManagers sessionManagers plainParams

    runTLSSimple params

    -- and resume
    sessionParams <- readClientSessionRef sessionRefs
    expectJust "session param should be Just" sessionParams
    let params2 =
            setEMSMode ems2 $
                setPairParamsSessionResuming (fromJust sessionParams) params

    let version = getConnectVersion params2
        emsVersion = version >= TLS10 && version <= TLS12

    if emsVersion && use ems && not (use ems2)
        then runTLSFailure params2 handshake handshake
        else do
            runTLSSimple params2
            mSessionParams2 <- readClientSessionRef sessionRefs
            let sameSession = sessionParams == mSessionParams2
                sameUse = use ems == use ems2
            when emsVersion (sameSession `shouldBe` sameUse)
  where
    use (NoEMS, _) = False
    use (_, NoEMS) = False
    use _ = True

--------------------------------------------------------------

handshake_alpn :: (ClientParams, ServerParams) -> IO ()
handshake_alpn (clientParam, serverParam) = do
    let clientParam' =
            clientParam
                { clientHooks =
                    (clientHooks clientParam)
                        { onSuggestALPN = return $ Just ["h2", "http/1.1"]
                        }
                }
        serverParam' =
            serverParam
                { serverHooks =
                    (serverHooks serverParam)
                        { onALPNClientSuggest = Just alpn
                        }
                }
        params' = (clientParam', serverParam')
    runTLSSuccess params' hsClient hsServer
  where
    hsClient ctx = do
        handshake ctx
        proto <- getNegotiatedProtocol ctx
        proto `shouldBe` Just "h2"
    hsServer ctx = do
        handshake ctx
        proto <- getNegotiatedProtocol ctx
        proto `shouldBe` Just "h2"
    alpn xs
        | "h2" `elem` xs = return "h2"
        | otherwise = return "http/1.1"

handshake_alpn_rejects_unoffered_server_selection :: IO ()
handshake_alpn_rejects_unoffered_server_selection = do
    (clientParam, serverParam) <- generate arbitraryPairParams13
    let params = alpnParams clientParam serverParam (const $ pure "h2")
    withPairContextWith (id, id) params $ \(cctx, sctx) ->
        concurrently_
            (handshake sctx `shouldThrow` serverRejectedUnofferedALPN)
            (handshake cctx `shouldThrow` anyTLSException)

handshake_alpn_rejects_unoffered_client_selection :: IO ()
handshake_alpn_rejects_unoffered_client_selection = do
    (clientParam, serverParam) <- generate arbitraryPairParams13
    let params = alpnParams clientParam serverParam (pure . unsafeHead)
    withPairContextWith (id, id) params $ \(cctx, sctx) -> do
        contextHookSetHandshake13Recv cctx tamperALPN
        concurrently_
            (handshake sctx `shouldThrow` anyTLSException)
            (handshake cctx `shouldThrow` clientRejectedUnofferedALPN)
  where
    tamperALPN (EncryptedExtensions13 exts) =
        pure $ EncryptedExtensions13 $ map replaceALPN exts
    tamperALPN hs = pure hs
    replaceALPN ext@(ExtensionRaw eid _)
        | eid == EID_ApplicationLayerProtocolNegotiation =
            toExtensionRaw $ ApplicationLayerProtocolNegotiation ["h2"]
        | otherwise = ext

alpnParams
    :: ClientParams
    -> ServerParams
    -> ([B.ByteString] -> IO B.ByteString)
    -> (ClientParams, ServerParams)
alpnParams clientParam serverParam select =
    ( clientParam
        { clientHooks =
            (clientHooks clientParam)
                { onSuggestALPN = pure $ Just ["http/1.1"]
                }
        }
    , serverParam
        { serverHooks =
            (serverHooks serverParam)
                { onALPNClientSuggest = Just select
                }
        }
    )

serverRejectedUnofferedALPN :: TLSException -> Bool
serverRejectedUnofferedALPN (HandshakeFailed (Error_Protocol msg alert)) =
    msg == "ALPN callback selected a protocol not offered by the client"
        && alert == NoApplicationProtocol
serverRejectedUnofferedALPN _ = False

clientRejectedUnofferedALPN :: TLSException -> Bool
clientRejectedUnofferedALPN (HandshakeFailed (Error_Protocol msg alert)) =
    msg == "server selected an ALPN protocol not offered by the client"
        && alert == IllegalParameter
clientRejectedUnofferedALPN _ = False

-- RFC 6066 Section 3: HostName is <1..2^16-1>, so a client with an
-- empty server name sends no server_name, and the server sees none.
handshake_sni_empty :: IO ()
handshake_sni_empty = do
    CSP12 (clientParam, serverParam) <- generate arbitrary
    let clientParam' = clientParam{clientServerIdentification = ("", "")}
    runTLSSuccess (clientParam', serverParam) hs hs
  where
    hs ctx = do
        handshake ctx
        msni <- getClientSNI ctx
        msni `shouldBe` Nothing

-- RFC 6066 Section 3: HostName is ASCII, so the client refuses a U-label
-- before sending anything rather than truncating it ('\x161' to 'a').
handshake_sni_non_ascii :: IO ()
handshake_sni_non_ascii = do
    CSP12 (clientParam, serverParam) <- generate arbitrary
    let clientParam' =
            clientParam
                { clientServerIdentification = ("ex\x161mple.com", "")
                , clientUseServerNameIndication = True
                }
    -- truncated, it would wait for a server which never answers
    r <- timeout 10000000 $
        withPairContext (clientParam', serverParam) $ \(cctx, _) ->
            handshake cctx `shouldThrow` anyTLSException
    r `shouldSatisfy` isJust

-- RFC 6066 Section 3: the server_name_list MUST NOT contain more than one
-- name of the same name_type, and HostName is an ASCII DNS host name.  The
-- ClientHello's server_name is replaced on its way to the server, which
-- must refuse it with illegal_parameter.
handshake_sni_illegal :: [B.ByteString] -> IO ()
handshake_sni_illegal names = do
    CSP12 (clientParam, serverParam) <- generate arbitrary
    let entry name =
            B.concat [B.pack [0, len `shiftR` 8, len], name]
          where
            len = fromIntegral $ B.length name
        list = B.concat $ map entry names
        listLen = fromIntegral $ B.length list
        sni = B.concat [B.pack [listLen `shiftR` 8, listLen], list]
        replace (ClientHello ch) =
            pure $
                ClientHello
                    ch
                        { chExtensions =
                            ExtensionRaw EID_ServerName sni
                                : filter
                                    (\(ExtensionRaw eid _) -> eid /= EID_ServerName)
                                    (chExtensions ch)
                        }
        replace hs = pure hs
    r <- timeout 10000000 $
        withPairContextWith (id, id) (clientParam, serverParam) $ \(cctx, sctx) -> do
            contextHookSetHandshakeRecv sctx replace
            concurrently_
                (handshake sctx `shouldThrow` rejectedAsIllegalParameter)
                (void (E.try (handshake cctx) :: IO (Either TLSException ())))
    r `shouldSatisfy` isJust

handshake_sni :: (ClientParams, ServerParams) -> IO ()
handshake_sni (clientParam, serverParam) = do
    ref <- newIORef Nothing
    let clientParam' =
            clientParam
                { clientServerIdentification = (serverName, "")
                }
        serverParam' =
            serverParam
                { serverHooks =
                    (serverHooks serverParam)
                        { onServerNameIndication = onSNI ref
                        }
                }
        params' = (clientParam', serverParam')
    runTLSSuccess params' hsClient hsServer
    receivedName <- readIORef ref
    receivedName `shouldBe` Just (Just serverName)
  where
    hsClient ctx = do
        handshake ctx
        msni <- getClientSNI ctx
        expectMaybe "C: SNI should be Just" serverName msni
    hsServer ctx = do
        handshake ctx
        msni <- getClientSNI ctx
        expectMaybe "S: SNI should be Just" serverName msni
    onSNI ref name = do
        mx <- readIORef ref
        mx `shouldBe` Nothing
        writeIORef ref (Just name)
        return (Credentials [])
    serverName = "haskell.org"

--------------------------------------------------------------

newtype CSP12 = CSP12 (ClientParams, ServerParams) deriving (Show)

instance Arbitrary CSP12 where
    arbitrary = CSP12 <$> arbitraryPairParams12

handshake12_renegotiation :: CSP12 -> IO ()
handshake12_renegotiation (CSP12 (cparams, sparams)) = do
    renegDisabled <- generate arbitrary
    let sparams' =
            sparams
                { serverSupported =
                    (serverSupported sparams)
                        { supportedClientInitiatedRenegotiation = not renegDisabled
                        }
                }
    if renegDisabled
        then runTLSFailure (cparams, sparams') hsClient hsServer
        else runTLSSimple (cparams, sparams')
  where
    hsClient ctx = handshake ctx >> handshake ctx
    -- recvData receives the alert from the second handshake
    hsServer ctx = handshake ctx >> void (recvData ctx)

-- RFC 5246 Section 6.2.1: application data may come between the handshake
-- messages of a renegotiation.  The server sends some before it reads the
-- client's ClientHello, so it reaches the client ahead of ServerHello.
handshake12_renegotiation_interleaved :: IO ()
handshake12_renegotiation_interleaved = do
    CSP12 (cparams, sparams) <- generate arbitrary
    let sparams' =
            sparams
                { serverSupported =
                    (serverSupported sparams)
                        { supportedClientInitiatedRenegotiation = True
                        }
                }
    sent <- newEmptyMVar
    r <- timeout 10000000 $
        withPairContextWith (id, id) (cparams, sparams') $ \(cctx, sctx) -> do
            concurrently_ (handshake sctx) (handshake cctx)
            concurrently_
                ( do
                    sendData sctx "during"
                    putMVar sent ()
                    recvData sctx `shouldReturn` "after"
                )
                ( do
                    takeMVar sent
                    handshake cctx
                    recvData cctx `shouldReturn` "during"
                    sendData cctx "after"
                )
    r `shouldSatisfy` isJust

-- RFC 5246 Section 7.4.1.1: a client ignores HelloRequest while it is
-- negotiating.  One is put ahead of the server's ChangeCipherSpec.
handshake12_hello_request_ignored :: IO ()
handshake12_hello_request_ignored = do
    CSP12 params <- generate arbitrary
    sends <- newIORef (0 :: Int)
    let injectHelloRequest be =
            be
                { backendSend = \bs -> do
                    n <- atomicModifyIORef' sends $ \i -> (i + 1, i)
                    when (n == 1) $ backendSend be $ B.pack [22, 3, 3, 0, 4, 0, 0, 0, 0]
                    backendSend be bs
                }
    r <- timeout 10000000 $
        withPairContextWith (id, injectHelloRequest) params $ \(cctx, sctx) ->
            concurrently_ (handshake sctx) (handshake cctx)
    r `shouldSatisfy` isJust

-- RFC 5746 Section 3.7: when a connection with secure renegotiation is
-- renegotiated, ClientHello must not contain the SCSV and must contain
-- the renegotiation_info extension.  The second ClientHello is tampered
-- with on its way to the server, which must abort with handshake_failure.
handshake12_renegotiation_tampered :: (ClientHello -> ClientHello) -> IO ()
handshake12_renegotiation_tampered tamper = do
    CSP12 (cparams, sparams) <- generate arbitrary
    let cparams' =
            cparams
                { clientSupported =
                    (clientSupported cparams)
                        { supportedSecureRenegotiation = True
                        }
                }
        sparams' =
            sparams
                { serverSupported =
                    (serverSupported sparams)
                        { supportedSecureRenegotiation = True
                        , supportedClientInitiatedRenegotiation = True
                        }
                }
    count <- newIORef (0 :: Int)
    let tamperSecond (ClientHello ch) = do
            n <- atomicModifyIORef' count $ \i -> (i + 1, i)
            pure $ ClientHello $ if n == 0 then ch else tamper ch
        tamperSecond hs = pure hs
    r <- timeout 10000000 $
        withPairContextWith (id, id) (cparams', sparams') $ \(cctx, sctx) -> do
            contextHookSetHandshakeRecv sctx tamperSecond
            concurrently_ (handshake sctx) (handshake cctx)
            concurrently_
                (recvData sctx `shouldThrow` rejectedAsHandshakeFailure)
                ( void
                    (E.try (handshake cctx >> recvData cctx) :: IO (Either TLSException B.ByteString))
                )
    r `shouldSatisfy` isJust

rejectedAsHandshakeFailure :: TLSException -> Bool
rejectedAsHandshakeFailure (HandshakeFailed (Error_Protocol _ HandshakeFailure)) = True
rejectedAsHandshakeFailure (Terminated _ _ (Error_Protocol _ HandshakeFailure)) = True
rejectedAsHandshakeFailure _ = False

handshake12_session_resumption :: CSP12 -> IO ()
handshake12_session_resumption (CSP12 plainParams) = do
    sessionRefs <- twoSessionRefs
    let sessionManagers = twoSessionManagers sessionRefs

    let params = setPairParamsSessionManagers sessionManagers plainParams

    runTLSSimple params

    -- and resume
    sessionParams <- readClientSessionRef sessionRefs
    expectJust "session param should be Just" sessionParams
    let params2 = setPairParamsSessionResuming (fromJust sessionParams) params

    runTLSPredicate params2 (maybe False infoTLS12Resumption)

-- RFC 5246 Section 7.4.1.2: a client resuming a session MUST offer its
-- cipher suite.  When it asks to resume one and offers none the server can
-- use, that is what is reported -- illegal_parameter, as when a cipher could
-- be chosen -- rather than the missing common cipher.
handshake12_session_resumption_cipher_missing :: CSP12 -> IO ()
handshake12_session_resumption_cipher_missing (CSP12 plainParams) = do
    sessionRefs <- twoSessionRefs
    let sessionManagers = twoSessionManagers sessionRefs
        params = setPairParamsSessionManagers sessionManagers plainParams
    runTLSSimple params
    sessionParams <- readClientSessionRef sessionRefs
    expectJust "session param should be Just" sessionParams
    let params2 = setPairParamsSessionResuming (fromJust sessionParams) params
        -- TLS_RSA_WITH_NULL_MD5, which the server does not support
        nullCiphers (ClientHello ch) = pure $ ClientHello ch{chCiphers = [CipherId 0x0001]}
        nullCiphers hs = pure hs
    withPairContextWith (id, id) params2 $ \(cctx, sctx) -> do
        contextHookSetHandshakeRecv sctx nullCiphers
        concurrently_
            (handshake sctx `shouldThrow` serverRejectedMissingCipher)
            (handshake cctx `shouldThrow` anyTLSException)

serverRejectedMissingCipher :: TLSException -> Bool
serverRejectedMissingCipher (HandshakeFailed (Error_Protocol _ IllegalParameter)) = True
serverRejectedMissingCipher _ = False

-- RFC 5077 Sections 3.2 and 3.3: a server sends the session_ticket
-- extension and NewSessionTicket only to a client that sent the
-- extension.  The client's session_ticket is removed on its way to a
-- server whose session manager uses tickets, and the client must then
-- receive neither.
handshake12_session_ticket_unoffered :: IO ()
handshake12_session_ticket_unoffered = do
    CSP12 (cparams, sparams) <- generate arbitrary
    let sparams' =
            sparams
                { serverShared =
                    (serverShared sparams){sharedSessionManager = oneSessionTicket}
                }
        unoffer (ClientHello ch) =
            pure $
                ClientHello
                    ch
                        { chExtensions =
                            filter
                                (\(ExtensionRaw eid _) -> eid /= EID_SessionTicket)
                                (chExtensions ch)
                        }
        unoffer hs = pure hs
    received <- newIORef []
    let record hs = modifyIORef received (hs :) >> pure hs
    withPairContextWith (id, id) (cparams, sparams') $ \(cctx, sctx) -> do
        contextHookSetHandshakeRecv sctx unoffer
        contextHookSetHandshakeRecv cctx record
        concurrently_ (handshake sctx) (handshake cctx)
    hss <- readIORef received
    let ticketExt (ServerHello sh) =
            any (\(ExtensionRaw eid _) -> eid == EID_SessionTicket) (shExtensions sh)
        ticketExt _ = False
        newTicket NewSessionTicket{} = True
        newTicket _ = False
    filter (\h -> ticketExt h || newTicket h) hss `shouldBe` []

handshake12_session_ticket :: CSP12 -> IO ()
handshake12_session_ticket (CSP12 plainParams) = do
    sessionRefs <- twoSessionRefs
    let sessionManagers0 = twoSessionManagers sessionRefs
        sessionManagers = (fst sessionManagers0, oneSessionTicket)

    let params = setPairParamsSessionManagers sessionManagers plainParams

    runTLSSimple params

    -- and resume
    sessionParams <- readClientSessionRef sessionRefs
    expectJust "session param should be Just" sessionParams
    let params2 = setPairParamsSessionResuming (fromJust sessionParams) params

    runTLSPredicate params2 (maybe False infoTLS12Resumption)

-- | A session established with the parameters, which are returned with its
-- session managers.
establishSession
    :: (ClientParams, ServerParams)
    -> IO ((ClientParams, ServerParams), (SessionID, SessionData))
establishSession params0 = do
    sessionRefs <- twoSessionRefs
    let params = setPairParamsSessionManagers (twoSessionManagers sessionRefs) params0
    runTLSSimple params
    sessionParams <- readClientSessionRef sessionRefs
    expectJust "session param should be Just" sessionParams
    return (params, fromJust sessionParams)

resumedWith :: Bool -> Cipher -> Maybe Information -> Bool
resumedWith resumed cipher =
    maybe False $ \i -> infoTLS12Resumption i == resumed && infoCipher i == cipher

cipher12A, cipher12B :: Cipher
cipher12A = cipher_ECDHE_RSA_WITH_AES_128_GCM_SHA256
cipher12B = cipher_ECDHE_RSA_WITH_AES_256_GCM_SHA384

-- The client offers both ciphers, and the server prefers the first given.
pairParams12 :: [Cipher] -> CSP12 -> (ClientParams, ServerParams)
pairParams12 serverCiphers (CSP12 (cparams, sparams)) =
    ( cparams{clientSupported = supported [cipher12A, cipher12B]}
    , withServerCiphers serverCiphers sparams
    )
  where
    supported ciphers =
        defaultSupported{supportedVersions = [TLS12], supportedCiphers = ciphers}

withServerCiphers :: [Cipher] -> ServerParams -> ServerParams
withServerCiphers ciphers sparams =
    sparams
        { serverSupported =
            defaultSupported{supportedVersions = [TLS12], supportedCiphers = ciphers}
        }

-- RFC 5246 Section 7.4.1.3: cipher_suite is that of the session resumed.
handshake12_resumption_cipher :: CSP12 -> IO ()
handshake12_resumption_cipher csp = do
    (params, session) <- establishSession $ pairParams12 [cipher12A, cipher12B] csp
    let (cparams, sparams) = setPairParamsSessionResuming session params
        run ciphers = runTLSPredicate (cparams, withServerCiphers ciphers sparams)
    run [cipher12B, cipher12A] $ resumedWith True cipher12A
    -- The server does not support it any more.
    run [cipher12B] $ resumedWith False cipher12B

handshake12_resumption_other_cipher :: CSP12 -> IO ()
handshake12_resumption_other_cipher csp = do
    (params, session) <- establishSession $ pairParams12 [cipher12A, cipher12B] csp
    let other (ServerHello sh) = pure $ ServerHello sh{shCipher = CipherId (cipherID cipher12B)}
        other hs = pure hs
    withPairContextWith (id, id) (setPairParamsSessionResuming session params) $ \(cctx, sctx) -> do
        contextHookSetHandshakeRecv cctx other
        concurrently_
            (handshake sctx `shouldThrow` anyTLSException)
            (handshake cctx `shouldThrow` serverRejectedMissingCipher)

-- The client is made to offer a session of another server name.
handshake12_resumption_other_sni :: CSP12 -> IO ()
handshake12_resumption_other_sni csp = do
    ((cparams, sparams), (sid, sdata)) <-
        establishSession $ named "a.example" $ pairParams12 [cipher12A] csp
    let session = (sid, sdata{sessionClientSNI = Just "b.example"})
        params = named "b.example" $ setPairParamsSessionResuming session (cparams, sparams)
        check ctx = do
            handshake ctx
            minfo <- contextGetInformation ctx
            minfo `shouldSatisfy` resumedWith False cipher12A
            getClientSNI ctx `shouldReturn` Just "b.example"
    runTLSSuccess params check check
  where
    named name (c, s) = (c{clientServerIdentification = (name, "")}, s)

-- RFC 5077 Section 3.3: a zero-length ticket is sent if none is issued after
-- session_ticket in ServerHello.
handshake12_ticket_declined :: CSP12 -> IO ()
handshake12_ticket_declined csp = runTLSSimple (cparams, sparams')
  where
    (cparams, sparams) = pairParams12 [cipher12A] csp
    sparams' =
        sparams
            { serverShared =
                (serverShared sparams)
                    { sharedSessionManager = noSessionManager{sessionUseTicket = True}
                    }
            }

-- A server which returns no session ID to a client with nothing to resume
-- in TLS 1.2.
handshake12_empty_session_id :: CSP12 -> IO ()
handshake12_empty_session_id csp = do
    ((cparams, sparams), (sid, sdata)) <- establishSession $ pairParams12 [cipher12A] csp
    let session = (sid, sdata{sessionVersion = TLS13, sessionFlags = []})
        sparams' = withoutSession sparams
        params = setPairParamsSessionResuming session (cparams, sparams')
    runTLSPredicate params $ resumedWith False cipher12A

-- With 'RequireEMS', neither the ID nor the ticket is offered.
handshake12_no_ems_session :: CSP12 -> IO ()
handshake12_no_ems_session csp = do
    ((cparams, sparams), (sid, sdata)) <- establishSession $ pairParams12 [cipher12A] csp
    forM_ [sid, B.replicate 100 1] $ \ident -> do
        ref <- newIORef []
        let session = (ident, sdata{sessionFlags = []})
            params = setPairParamsSessionResuming session (cparams, withoutSession sparams)
            record hs = modifyIORef ref (hs :) >> pure hs
            server ctx = contextHookSetHandshakeRecv ctx record >> handshake ctx
        runTLSSuccess params handshake server
        offered <- readIORef ref
        [chSession ch | ClientHello ch <- offered] `shouldBe` [Session Nothing]
        [ bs
            | ClientHello ch <- offered
            , ExtensionRaw EID_SessionTicket bs <- chExtensions ch
            , not (B.null bs)
            ]
            `shouldBe` []

withoutSession :: ServerParams -> ServerParams
withoutSession sparams =
    sparams{serverSupported = (serverSupported sparams){supportedSession = False}}

--------------------------------------------------------------

handshake13_full :: CSP13 -> IO ()
handshake13_full (CSP13 (cli, srv)) = do
    let cliSupported =
            defaultSupported
                { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                , supportedGroups = [X25519]
                }
        svrSupported =
            defaultSupported
                { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                , supportedGroups = [X25519]
                , supportedGroupsTLS13 = [[X25519]]
                }
        params =
            ( cli{clientSupported = cliSupported}
            , srv{serverSupported = svrSupported}
            )
    runTLSSimple13 params FullHandshake

-- A handshake that succeeds, for each group whose key exchange is a KEM.
--
-- Until this was added the suite had one ML-KEM test and it was a negative
-- one: a zero X25519 part, rejected before any shared secret was computed.
-- Nothing ran encapsulation and decapsulation to the end and checked the two
-- sides reached the same key, which is the one thing a key exchange has to
-- do.  An implementation that returned the ciphertext where the secret
-- belongs would have passed everything else here.
handshake13_kem :: Group -> CSP13 -> IO ()
handshake13_kem grp (CSP13 (cli, srv)) = do
    let cliSupported =
            defaultSupported
                { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                , supportedGroups = [grp]
                }
        svrSupported =
            defaultSupported
                { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                , supportedGroups = [grp]
                , supportedGroupsTLS13 = [[grp]]
                }
        params =
            ( cli{clientSupported = cliSupported}
            , srv{serverSupported = svrSupported}
            )
    runTLSSimple13 params FullHandshake

-- A handshake with an ML-DSA server certificate, and one with an ML-DSA
-- client certificate, for each parameter set.
handshake13_mldsa :: Int -> CSP13 -> IO ()
handshake13_mldsa n (CSP13 (cli, srv)) = do
    creds <- generate arbitraryCredentialsOfEachMLDSA
    let cred = creds !! n
        -- one group on both sides, so the mode is a full handshake and not
        -- a retry, which is what this is asserting about
        cliSupported =
            (clientSupported cli)
                { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                , supportedGroups = [X25519]
                }
        svrSupported =
            (serverSupported srv)
                { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                , supportedGroups = [X25519]
                , supportedGroupsTLS13 = [[X25519]]
                }
        params =
            ( cli{clientSupported = cliSupported}
            , srv
                { serverSupported = svrSupported
                , serverShared =
                    (serverShared srv){sharedCredentials = Credentials [cred]}
                }
            )
    runTLSSimple13 params FullHandshake

handshake13_mldsa_client :: Int -> CSP13 -> IO ()
handshake13_mldsa_client n (CSP13 (clientParam, serverParam)) = do
    creds <- generate arbitraryCredentialsOfEachMLDSA
    let cred = creds !! n
        clientParam' =
            clientParam
                { clientHooks =
                    (clientHooks clientParam)
                        { onCertificateRequest = \_ -> return $ Just cred
                        }
                }
        serverParam' =
            serverParam
                { serverWantClientCert = True
                , serverHooks =
                    (serverHooks serverParam)
                        { onClientCertificate = \chain ->
                            if chain == fst cred
                                then return CertificateUsageAccept
                                else return (CertificateUsageReject CertificateRejectUnknownCA)
                        }
                , serverSupported =
                    (serverSupported serverParam)
                        { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                        , supportedGroups = [X25519]
                        , supportedGroupsTLS13 = [[X25519]]
                        }
                }
        clientParam'' =
            clientParam'
                { clientSupported =
                    (clientSupported clientParam)
                        { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                        , supportedGroups = [X25519]
                        }
                }
    runTLSSimple13 (clientParam'', serverParam') FullHandshake

-- A CertificateVerify naming a scheme the key cannot have made.
--
-- The second byte of an ML-DSA scheme is one RSASSA-PSS also uses, so code
-- that looks at it alone answers for the wrong algorithm; this is here to
-- catch that, and to pin the alert, which has to be illegal_parameter and
-- not decrypt_error -- the field is wrong, rather than the signature.
handshake13_mldsa_wrong_scheme :: IO ()
handshake13_mldsa_wrong_scheme = do
    CSP13 (cli, srv) <- generate arbitrary
    creds <- generate arbitraryCredentialsOfEachMLDSA
    cred : _ <- return creds -- ML-DSA-44
    let cliSupported =
            (clientSupported cli)
                { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                , supportedGroups = [X25519]
                }
        svrSupported =
            (serverSupported srv)
                { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                , supportedGroups = [X25519]
                , supportedGroupsTLS13 = [[X25519]]
                }
        params =
            ( cli{clientSupported = cliSupported}
            , srv
                { serverSupported = svrSupported
                , serverShared =
                    (serverShared srv){sharedCredentials = Credentials [cred]}
                }
            )
    withPairContextWith (id, id) params $ \(cctx, sctx) -> do
        contextHookSetHandshake13Recv cctx relabel
        concurrently_
            (handshake cctx `shouldThrow` clientRejectedTheScheme)
            (handshake sctx `shouldThrow` anyTLSException)
  where
    -- The signature is the one ML-DSA-44 made; only the scheme is changed,
    -- to another ML-DSA size, which the key cannot have signed under.
    relabel (CertVerify13 (DigitallySigned _ sig)) =
        pure $ CertVerify13 $ DigitallySigned MLDSA65 sig
    relabel hs = pure hs

-- The reason as well as the alert.  Matching the alert alone would also be
-- satisfied by an illegal_parameter raised for some other reason, which is
-- not what this is asking about.
clientRejectedTheScheme :: TLSException -> Bool
clientRejectedTheScheme (HandshakeFailed (Error_Protocol msg alert)) =
    alert == IllegalParameter && "does not fit the public key" `isInfixOf` msg
clientRejectedTheScheme _ = False

handshake13_hrr :: CSP13 -> IO ()
handshake13_hrr (CSP13 (cli, srv)) = do
    let cliSupported =
            defaultSupported
                { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                , supportedGroups = [P256, X25519]
                }
        svrSupported =
            defaultSupported
                { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                , supportedGroups = [X25519]
                , supportedGroupsTLS13 = [[X25519]]
                }
        params =
            ( cli{clientSupported = cliSupported}
            , srv{serverSupported = svrSupported}
            )
    runTLSSimple13 params HelloRetryRequest

handshake13_psk :: CSP13 -> IO ()
handshake13_psk (CSP13 (cli, srv)) = do
    let cliSupported =
            defaultSupported
                { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                , supportedGroups = [P256, X25519]
                }
        svrSupported =
            defaultSupported
                { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                , supportedGroups = [X25519]
                , supportedGroupsTLS13 = [[X25519]]
                }
        params0 =
            ( cli{clientSupported = cliSupported}
            , srv{serverSupported = svrSupported}
            )

    sessionRefs <- twoSessionRefs
    let sessionManagers = twoSessionManagers sessionRefs

    let params = setPairParamsSessionManagers sessionManagers params0

    runTLSSimple13 params HelloRetryRequest

    -- and resume
    sessionParams <- readClientSessionRef sessionRefs
    expectJust "session param should be Just" sessionParams
    let params2 = setPairParamsSessionResuming (fromJust sessionParams) params

    runTLSSimple13 params2 PreSharedKey

-- RFC 8446 Section 4.6.1: a TLS 1.3 PSK resumes only a TLS 1.3 session.
-- The server's session manager answers the client's PSK identity with a
-- TLS 1.2 session, which has no ticket information; the server must
-- fall back to a full handshake rather than fail.
handshake13_psk_tls12_session :: IO ()
handshake13_psk_tls12_session = do
    CSP12 params12 <- generate arbitrary
    refs12 <- twoSessionRefs
    runTLSSimple $ setPairParamsSessionManagers (twoSessionManagers refs12) params12
    Just (_, sdata12) <- readIORef (snd refs12)
    sessionVersion sdata12 `shouldBe` TLS12

    CSP13 (cli, srv) <- generate arbitrary
    let cliSupported =
            defaultSupported
                { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                , supportedGroups = [P256, X25519]
                }
        svrSupported =
            defaultSupported
                { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                , supportedGroups = [X25519]
                , supportedGroupsTLS13 = [[X25519]]
                }
        params0 =
            ( cli{clientSupported = cliSupported}
            , srv{serverSupported = svrSupported}
            )
    refs13 <- twoSessionRefs
    let params = setPairParamsSessionManagers (twoSessionManagers refs13) params0
    runTLSSimple13 params HelloRetryRequest
    Just sessionParams <- readClientSessionRef refs13

    let tls12Manager =
            noSessionManager
                { sessionResume = \_ -> return $ Just sdata12
                , sessionResumeOnlyOnce = \_ -> return $ Just sdata12
                }
        params2 =
            setPairParamsSessionResuming sessionParams $
                setPairParamsSessionManagers (fst (twoSessionManagers refs13), tls12Manager) params0
    -- The key share is for the group of the earlier session, so no
    -- HelloRetryRequest, and the PSK is not used.
    runTLSSimple13 params2 FullHandshake

-- RFC 9846 Section 4.3
handshake_duplicate_extension :: CSP13 -> IO ()
handshake_duplicate_extension (CSP13 (cparams, sparams)) =
    withPairContext (cparams', sparams) $ \(cctx, sctx) ->
        concurrently_
            (handshake sctx `shouldThrow` duplicate)
            (handshake cctx `shouldThrow` anyTLSException)
  where
    ext = ExtensionRaw (ExtensionID 0xfff0)
    cparams' =
        cparams
            { clientShared =
                (clientShared cparams){sharedHelloExtensions = [ext "a", ext "b"]}
            }
    duplicate (HandshakeFailed e@(Error_Packet_Parsing _)) =
        errorToAlertDescription e == IllegalParameter
    duplicate _ = False

-- RFC 9846 Section 6.1: close_notify follows user_canceled.
recv_user_canceled :: Version -> IO ()
recv_user_canceled ver = do
    params <-
        generate $ if ver == TLS13 then arbitraryPairParams13 else arbitraryPairParams12
    withPairContext params $ \(cctx, sctx) -> do
        concurrently_ (handshake sctx) (handshake cctx)
        let alert desc
                | ver == TLS13 = sendPacket13 cctx $ Alert13 [(AlertLevel_Warning, desc)]
                | otherwise = sendPacket12 cctx $ Alert [(AlertLevel_Warning, desc)]
        concurrently_
            (alert UserCanceled >> sendData cctx "x" >> alert CloseNotify)
            $ do
                recvData sctx `shouldReturn` "x"
                recvData sctx `shouldReturn` ""
                closeNotifyReceived sctx `shouldReturn` True

pairParams13 :: [Group] -> CSP13 -> (ClientParams, ServerParams)
pairParams13 groups (CSP13 (cparams, sparams)) =
    ( cparams{clientSupported = supported}
    , sparams{serverSupported = supported{supportedGroupsTLS13 = [groups]}}
    )
  where
    supported =
        defaultSupported
            { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
            , supportedGroups = groups
            }

handshake13_psk_group_removed :: CSP13 -> IO ()
handshake13_psk_group_removed csp = do
    (params, session) <- establishSession $ pairParams13 [X25519, P256] csp
    let (cparams, sparams) = setPairParamsSessionResuming session params
        cparams' = cparams{clientSupported = (clientSupported cparams){supportedGroups = [P256]}}
    runTLSSimple13 (cparams', sparams) PreSharedKey

handshake13_no_session :: CSP13 -> IO ()
handshake13_no_session csp = do
    sessionRefs <- twoSessionRefs
    let (cparams, sparams) =
            setPairParamsSessionManagers (twoSessionManagers sessionRefs) $
                pairParams13 [X25519] csp
    runTLSSimple13 (cparams, withoutSession sparams) FullHandshake
    readClientSessionRef sessionRefs `shouldReturn` Nothing

handshake13_psk_ticket :: CSP13 -> IO ()
handshake13_psk_ticket (CSP13 (cli, srv)) = do
    let cliSupported =
            defaultSupported
                { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                , supportedGroups = [P256, X25519]
                }
        svrSupported =
            defaultSupported
                { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                , supportedGroups = [X25519]
                , supportedGroupsTLS13 = [[X25519]]
                }
        params0 =
            ( cli{clientSupported = cliSupported}
            , srv{serverSupported = svrSupported}
            )

    sessionRefs <- twoSessionRefs
    let sessionManagers0 = twoSessionManagers sessionRefs
        sessionManagers = (fst sessionManagers0, oneSessionTicket)

    let params = setPairParamsSessionManagers sessionManagers params0

    runTLSSimple13 params HelloRetryRequest

    -- and resume
    sessionParams <- readClientSessionRef sessionRefs
    expectJust "session param should be Just" sessionParams
    let params2 = setPairParamsSessionResuming (fromJust sessionParams) params

    runTLSSimple13 params2 PreSharedKey

handshake13_psk_fallback :: CSP13 -> IO ()
handshake13_psk_fallback (CSP13 (cli, srv)) = do
    let cliSupported =
            defaultSupported
                { supportedCiphers =
                    [ cipher13_AES_128_GCM_SHA256
                    , cipher13_AES_128_CCM_SHA256
                    ]
                , supportedGroups = [P256, X25519]
                }
        svrSupported =
            defaultSupported
                { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                , supportedGroups = [X25519]
                , supportedGroupsTLS13 = [[X25519]]
                }
        params0 =
            ( cli{clientSupported = cliSupported}
            , srv{serverSupported = svrSupported}
            )

    sessionRefs <- twoSessionRefs
    let sessionManagers = twoSessionManagers sessionRefs

    let params = setPairParamsSessionManagers sessionManagers params0

    runTLSSimple13 params HelloRetryRequest

    -- resumption fails because GCM cipher is not supported anymore, full
    -- handshake is not possible because X25519 has been removed, so we are
    -- back with P256 after hello retry
    sessionParams <- readClientSessionRef sessionRefs
    expectJust "session param should be Just" sessionParams
    let (cli2, srv2) = setPairParamsSessionResuming (fromJust sessionParams) params
        srv2' =
            srv2{serverSupported = svrSupported'}
        svrSupported' =
            defaultSupported
                { supportedCiphers = [cipher13_AES_128_CCM_SHA256]
                , supportedGroups = [P256]
                , supportedGroupsTLS13 = [[P256]]
                }

    runTLSSimple13 (cli2, srv2') HelloRetryRequest

-- RFC 8446 Section 4.2.11.2: after HelloRetryRequest the binder covers
-- message_hash(ClientHello1), the HelloRetryRequest and the truncated
-- ClientHello2.  It is computed here from the bytes on the wire, so that
-- the client and the server cannot agree on another definition.
handshake13_psk_hrr_binder :: IO ()
handshake13_psk_hrr_binder = do
    (cli, srv) <- generate arbitraryPairParams13
    let supported grp =
            defaultSupported
                { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                , supportedGroups = [grp]
                , supportedGroupsTLS13 = [[grp]]
                }
        params0 =
            ( cli{clientSupported = (supported X25519){supportedGroups = [X25519, P256]}}
            , srv{serverSupported = supported X25519}
            )
    sessionRefs <- twoSessionRefs
    let params = setPairParamsSessionManagers (twoSessionManagers sessionRefs) params0
    runTLSSimple13 params FullHandshake

    -- The key share is for X25519, the group of the session, and the server
    -- now asks for P-256.
    sessionParams <- readClientSessionRef sessionRefs
    expectJust "session param should be Just" sessionParams
    let (pc, ps) = setPairParamsSessionResuming (fromJust sessionParams) params
        psk = sessionSecret $ snd $ fromJust sessionParams
    cSent <- newIORef []
    sSent <- newIORef []
    let record ref be = be{backendSend = \bs -> modifyIORef ref (bs :) >> backendSend be bs}
        params2 = (pc, ps{serverSupported = supported P256})
    withPairContextWith (record cSent, record sSent) params2 $ \(cctx, sctx) ->
        concurrently_ (handshake sctx) (handshake cctx)
    ch1 : ch2 : _ <- plainHandshakes . B.concat . reverse <$> readIORef cSent
    hrr : _ <- plainHandshakes . B.concat . reverse <$> readIORef sSent
    let binderLen = 32
        binder = B.drop (B.length ch2 - binderLen) ch2
        truncated = B.take (B.length ch2 - (2 + 1 + binderLen)) ch2
        sha256 :: B.ByteString -> B.ByteString
        sha256 = BA.convert . H.hashWith H.SHA256
        messageHash = B.pack [254, 0, 0, fromIntegral binderLen] <> sha256 ch1
        early = hkdfExtract SHA256 (BA.zero 32) (BA.convert psk) :: BA.ScrubbedBytes
        binderKey = hkdfExpandLabel SHA256 early "res binder" (sha256 "") 32 :: BA.ScrubbedBytes
        finishedKey = hkdfExpandLabel SHA256 binderKey "finished" "" 32 :: B.ByteString
        expected =
            BA.convert
                ( HMAC.hmac finishedKey (sha256 $ messageHash <> hrr <> truncated)
                    :: HMAC.HMAC H.SHA256
                )
    binder `shouldBe` expected
  where
    -- The handshake messages of the plaintext records, in order.
    plainHandshakes = messages . B.concat . handshakeRecords
    handshakeRecords bs
        | B.length bs < 5 = []
        | otherwise =
            let len = fromIntegral (B.index bs 3) * 256 + fromIntegral (B.index bs 4)
                (body, rest) = B.splitAt len $ B.drop 5 bs
             in [body | B.head bs == 22] ++ handshakeRecords rest
    messages m
        | B.length m < 4 = []
        | otherwise =
            let len =
                    fromIntegral (B.index m 1) * 65536
                        + fromIntegral (B.index m 2) * 256
                        + fromIntegral (B.index m 3)
                (msg, rest) = B.splitAt (4 + len) m
             in msg : messages rest

handshake13_0rtt :: CSP13 -> IO ()
handshake13_0rtt (CSP13 (cli, srv)) = do
    let cliSupported =
            defaultSupported
                { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                , supportedGroups = [P256, X25519]
                }
        svrSupported =
            defaultSupported
                { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                , supportedGroups = [X25519]
                , supportedGroupsTLS13 = [[X25519]]
                }
        cliHooks =
            defaultClientHooks
                { onSuggestALPN = return $ Just ["h2"]
                }
        svrHooks =
            defaultServerHooks
                { onALPNClientSuggest = Just (return . unsafeHead)
                }
        params0 =
            ( cli
                { clientSupported = cliSupported
                , clientHooks = cliHooks
                }
            , srv
                { serverSupported = svrSupported
                , serverHooks = svrHooks
                , serverEarlyDataSize = 2048
                }
            )

    sessionRefs <- twoSessionRefs
    let sessionManagers = twoSessionManagers sessionRefs

    let params = setPairParamsSessionManagers sessionManagers params0

    runTLSSimple13 params HelloRetryRequest
    runTLS0rtt params sessionRefs
    runTLS0rtt params sessionRefs
  where
    runTLS0rtt params sessionRefs = do
        -- and resume
        sessionParams <- readClientSessionRef sessionRefs
        expectJust "session param should be Just" sessionParams
        clearClientSessionRef sessionRefs
        earlyData <- B.pack <$> generate (someWords8 256)
        let (pc, ps) = setPairParamsSessionResuming (fromJust sessionParams) params
            params2 = (pc{clientUseEarlyData = True}, ps)

        runTLS0RTT params2 RTT0 earlyData

-- A ChangeCipherSpec written alone makes the next write wait for the
-- peer's delayed ACK.  The client sends it after HelloRetryRequest, with
-- its certificate, and with early data.
handshake13_ccs_not_alone :: IO ()
handshake13_ccs_not_alone = do
    (cli, srv) <- generate arbitraryPairParams13
    cred <- generate $ arbitraryClientCredential TLS13
    let cliSupported =
            defaultSupported
                { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                , supportedGroups = [P256, X25519]
                }
        svrSupported =
            defaultSupported
                { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                , supportedGroups = [X25519]
                , supportedGroupsTLS13 = [[X25519]]
                }
        params0 =
            ( cli
                { clientSupported = cliSupported
                , clientHooks =
                    (clientHooks cli){onCertificateRequest = \_ -> return $ Just cred}
                }
            , srv
                { serverSupported = svrSupported
                , serverWantClientCert = True
                , serverHooks =
                    (serverHooks srv)
                        { onClientCertificate = \_ -> return CertificateUsageAccept
                        }
                , serverEarlyDataSize = 2048
                }
            )
    sessionRefs <- twoSessionRefs
    let params = setPairParamsSessionManagers (twoSessionManagers sessionRefs) params0
    sent1 <- recordingClientSends params $ \(cCtx, sCtx) -> do
        concurrently_ (handshake cCtx) (handshake sCtx)
        concurrently_ (sendData sCtx "x") (recvDataAssert cCtx "x")
        mmode <- (>>= infoTLS13HandshakeMode) <$> contextGetInformation cCtx
        mmode `shouldBe` Just HelloRetryRequest
    filter (== ccs) sent1 `shouldBe` []
    Just sessionParams <- readClientSessionRef sessionRefs
    let (pc, ps) = setPairParamsSessionResuming sessionParams params
    sent2 <- recordingClientSends (pc{clientUseEarlyData = True}, ps) $ \(cCtx, sCtx) -> do
        concurrently_
            (handshake cCtx >> sendData cCtx "y" >> recvDataAssert cCtx "z")
            (handshake sCtx >> recvDataAssert sCtx "y" >> sendData sCtx "z")
        mmode <- (>>= infoTLS13HandshakeMode) <$> contextGetInformation cCtx
        mmode `shouldBe` Just RTT0
    filter (== ccs) sent2 `shouldBe` []
  where
    ccs = B.pack [20, 3, 3, 0, 1, 1]
    recordingClientSends params body = do
        ref <- newIORef []
        let wrap be = be{backendSend = \bs -> modifyIORef ref (bs :) >> backendSend be bs}
        _ <- withPairContextWith (wrap, id) params body
        reverse <$> readIORef ref

handshake13_0rtt_alpn :: IO ()
handshake13_0rtt_alpn = do
    (cli, srv) <- generate arbitraryPairParams13
    let cliSupported =
            defaultSupported
                { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                , supportedGroups = [X25519]
                }
        svrSupported =
            defaultSupported
                { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                , supportedGroups = [X25519]
                , supportedGroupsTLS13 = [[X25519]]
                }
        cliHooks =
            defaultClientHooks
                { onSuggestALPN = return $ Just ["h2"]
                }
        svrHooks =
            defaultServerHooks
                { onALPNClientSuggest = Just (return . unsafeHead)
                }
        params0 =
            ( cli
                { clientSupported = cliSupported
                , clientHooks = cliHooks
                }
            , srv
                { serverSupported = svrSupported
                , serverHooks = svrHooks
                , serverEarlyDataSize = 2048
                }
            )
    sessionRefs <- twoSessionRefs
    let params =
            setPairParamsSessionManagers
                (twoSessionManagers sessionRefs)
                params0
    runTLSSimple13 params FullHandshake

    sessionParams <- readClientSessionRef sessionRefs
    expectJust "session param should be Just" sessionParams
    sessionALPN (snd $ fromJust sessionParams) `shouldBe` Just "h2"
    let (pc, ps) = setPairParamsSessionResuming (fromJust sessionParams) params
        pc' =
            pc
                { clientUseEarlyData = True
                , clientHooks =
                    (clientHooks pc)
                        { onSuggestALPN = return $ Just ["http/1.1"]
                        }
                }
        ps' =
            ps
                { serverHooks =
                    (serverHooks ps)
                        { onALPNClientSuggest = Just (return . unsafeHead)
                        }
                }
    -- rejected early data is not re-sent under another ALPN protocol
    runTLSFailure
        (pc', ps')
        (\ctx -> handshake ctx >> sendData ctx "GET /admin HTTP/1.1\r\n\r\n" >> recvData ctx)
        (\ctx -> handshake ctx >> recvData ctx)

-- | Without 'clientResendEarlyData', the client learns whether its early
-- data was rejected.  If so, nothing is sent, also beyond
-- max_early_data_size, until it allows sending again.  Receiving goes on.
handshake13_0rtt_no_resend :: Bool -> Int -> IO ()
handshake13_0rtt_no_resend accept len = do
    (cli, srv) <- generate arbitraryPairParams13
    let params0 = fixGroupsX25519 (cli, srv{serverEarlyDataSize = 2048})
    sessionRefs <- twoSessionRefs
    let params = setPairParamsSessionManagers (twoSessionManagers sessionRefs) params0
    runTLSSimple13 params FullHandshake
    Just sessionParams <- readClientSessionRef sessionRefs
    let (pc, ps) = setPairParamsSessionResuming sessionParams params
        dat = B.pack $ take len $ cycle [0 .. 255]
        pc' = pc{clientUseEarlyData = True, clientResendEarlyData = False}
        ps' = if accept then ps else ps{serverEarlyDataSize = 0}
    received <- STM.newEmptyTMVarIO
    r <- timeout 10000000 $
        withPairContext (pc', ps') $ \(cctx, sctx) ->
            concurrently_
                ( do
                    handshake sctx
                    sendData sctx "h"
                    when accept $ recvAll sctx len `shouldReturn` dat
                    recvDataAssert sctx "x"
                    sendData sctx "y"
                )
                ( do
                    handshake cctx
                    isEarlyDataOffered cctx `shouldReturn` True
                    concurrently_
                        ( do
                            recvData cctx `shouldReturn` "h"
                            STM.atomically $ STM.putTMVar received ()
                            recvData cctx `shouldReturn` "y"
                        )
                        ( do
                            sendData cctx $ L.fromStrict dat
                            rejected <- STM.atomically $ earlyDataRejectedSTM cctx
                            rejected `shouldBe` not accept
                            when rejected $ do
                                sendData cctx "dropped"
                                sendDataWith cctx "dropped" (STM.retry :: STM.STM ())
                                    `shouldReturn` Right ()
                                STM.atomically $ STM.takeTMVar received
                                allowSendAfterRejectedEarlyData cctx
                            sendData cctx "x"
                        )
                )
    r `shouldSatisfy` isJust
  where
    recvAll ctx n
        | n <= 0 = return ""
        | otherwise = do
            bs <- recvData ctx
            when (B.null bs) $ fail "EOF"
            (bs <>) <$> recvAll ctx (n - B.length bs)

-- | Without early data, its result is known when 'handshake' returns.
handshake13_0rtt_not_offered :: IO ()
handshake13_0rtt_not_offered = do
    params <- generate arbitraryPairParams13
    withPairContext params $ \(cctx, sctx) ->
        concurrently_
            ( do
                handshake sctx
                STM.atomically (earlyDataRejectedSTM sctx) `shouldReturn` False
                recvDataAssert sctx "x"
            )
            ( do
                handshake cctx
                isEarlyDataOffered cctx `shouldReturn` False
                STM.atomically (earlyDataRejectedSTM cctx) `shouldReturn` False
                allowSendAfterRejectedEarlyData cctx
                sendData cctx "x"
            )

-- | 'sessionAppData' set when the server saves the session is what
-- 'onAccept0RTT' is given on resumption, and its answer decides 0RTT alone.
handshake13_0rtt_app_data :: Bool -> IO ()
handshake13_0rtt_app_data accept = do
    (cli, srv) <- generate arbitraryPairParams13
    let supported =
            defaultSupported
                { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                , supportedGroups = [X25519]
                , supportedGroupsTLS13 = [[X25519]]
                }
        params0 =
            ( cli{clientSupported = supported}
            , srv{serverSupported = supported, serverEarlyDataSize = 2048}
            )
    sessionRefs <- twoSessionRefs
    let (cmgr, smgr) = twoSessionManagers sessionRefs
        smgr' =
            smgr
                { sessionEstablish = \sid sdata ->
                    sessionEstablish smgr sid sdata{sessionAppData = Just "limits"}
                }
        params = setPairParamsSessionManagers (cmgr, smgr') params0
    runTLSSimple13 params FullHandshake

    sessionParams <- readClientSessionRef sessionRefs
    expectJust "session param should be Just" sessionParams
    seen <- newIORef Nothing
    let (pc, ps) = setPairParamsSessionResuming (fromJust sessionParams) params
        ps' =
            ps
                { serverHooks =
                    (serverHooks ps)
                        { onAccept0RTT = \sdata -> do
                            writeIORef seen $ sessionAppData sdata
                            return accept
                        }
                }
        mode = if accept then RTT0 else PreSharedKey
    runTLS0RTT (pc{clientUseEarlyData = True}, ps') mode "early data"
    readIORef seen `shouldReturn` Just "limits"

-- | 'sessionResumeOnlyOnce' is called only for a fresh 0RTT ClientHello
-- with a verified binder.  A stale one falls back to a full handshake
-- without it; a session it has used up already is resumed without 0RTT.
handshake13_0rtt_only_once :: Bool -> IO ()
handshake13_0rtt_only_once stale = handshake13_0rtt_aged $ if stale then Just id else Nothing

-- | An RTT wrapped around by a wall clock going back does not make a stale
-- ticket fresh.
handshake13_0rtt_wrapped_rtt :: IO ()
handshake13_0rtt_wrapped_rtt =
    handshake13_0rtt_aged $ Just $ \t -> t{estimatedRTT = Just (maxBound - 4)}

-- | The client's clock went back by an hour after receiving the ticket.
handshake13_0rtt_client_clock_back :: IO ()
handshake13_0rtt_client_clock_back = do
    (cli, srv) <- generate arbitraryPairParams13
    let supported =
            defaultSupported
                { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                , supportedGroups = [X25519]
                , supportedGroupsTLS13 = [[X25519]]
                }
        params0 =
            ( cli{clientSupported = supported}
            , srv{serverSupported = supported, serverEarlyDataSize = 2048}
            )
    sessionRefs <- twoSessionRefs
    let params = setPairParamsSessionManagers (twoSessionManagers sessionRefs) params0
    runTLSSimple13 params FullHandshake
    Just (sid, sdata) <- readClientSessionRef sessionRefs
    let future t = t{txrxTime = txrxTime t + 3600000}
        sdata' = sdata{sessionTicketInfo = future <$> sessionTicketInfo sdata}
        (pc, ps) = setPairParamsSessionResuming (sid, sdata') params
    runTLS0RTT (pc{clientUseEarlyData = True}, ps) RTT0 "early data"

-- | With 'Just', the ticket is made an hour old and modified further.
handshake13_0rtt_aged :: Maybe (TLS13TicketInfo -> TLS13TicketInfo) -> IO ()
handshake13_0rtt_aged mmodify = do
    let stale = isJust mmodify
        modify = fromMaybe id mmodify
    (cli, srv) <- generate arbitraryPairParams13
    let supported =
            defaultSupported
                { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                , supportedGroups = [X25519]
                , supportedGroupsTLS13 = [[X25519]]
                }
        params0 =
            ( cli{clientSupported = supported}
            , srv{serverSupported = supported, serverEarlyDataSize = 2048}
            )
    sessionRefs <- twoSessionRefs
    let (cmgr, smgr) = twoSessionManagers sessionRefs
        params = setPairParamsSessionManagers (cmgr, smgr) params0
    runTLSSimple13 params FullHandshake

    sessionParams <- readClientSessionRef sessionRefs
    expectJust "session param should be Just" sessionParams
    calls <- newIORef (0 :: Int)
    let -- an hour ago, far beyond the tolerance of the freshness check
        age sdata =
            sdata
                { sessionTicketInfo =
                    (\t -> modify t{txrxTime = txrxTime t - 3600000}) <$> sessionTicketInfo sdata
                }
        resume' f sid
            | stale = fmap age <$> f sid
            | otherwise = f sid
        smgr' =
            smgr
                { sessionResume = resume' (sessionResume smgr)
                , sessionResumeOnlyOnce = \sid -> do
                    modifyIORef' calls (+ 1)
                    if stale
                        then resume' (sessionResumeOnlyOnce smgr) sid
                        else return Nothing
                }
        (pc, ps) =
            setPairParamsSessionResuming (fromJust sessionParams) $
                setPairParamsSessionManagers (cmgr, smgr') params0
        mode = if stale then FullHandshake else PreSharedKey
    runTLS0RTT (pc{clientUseEarlyData = True}, ps) mode "early data"
    readIORef calls `shouldReturn` (if stale then 0 else 1)

handshake13_0rtt_fallback :: CSP13 -> IO ()
handshake13_0rtt_fallback (CSP13 (cli, srv)) = do
    group0 <- generate $ elements [P256, X25519]
    let cliSupported =
            defaultSupported
                { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                , supportedGroups = [P256, X25519]
                }
        svrSupported =
            defaultSupported
                { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                , supportedGroups = [group0]
                , supportedGroupsTLS13 = [[group0]]
                }
        params =
            ( cli{clientSupported = cliSupported}
            , srv
                { serverSupported = svrSupported
                , serverEarlyDataSize = 1024
                }
            )

    sessionRefs <- twoSessionRefs
    let sessionManagers = twoSessionManagers sessionRefs

    let params0 = setPairParamsSessionManagers sessionManagers params

    let mode = if group0 == P256 then FullHandshake else HelloRetryRequest
    runTLSSimple13 params0 mode

    -- and resume
    mSessionParams <- readClientSessionRef sessionRefs
    case mSessionParams of
        Nothing -> expectationFailure "session params: Just is expected"
        Just sessionParams -> do
            earlyData <- B.pack <$> generate (someWords8 256)
            group1 <- generate $ elements [P256, X25519]
            let (pc, ps) = setPairParamsSessionResuming sessionParams params0
                svrSupported1 =
                    defaultSupported
                        { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                        , supportedGroups = [group1]
                        , supportedGroupsTLS13 = [[group1]]
                        }
                params1 =
                    ( pc{clientUseEarlyData = True}
                    , ps
                        { serverEarlyDataSize = 0
                        , serverSupported = svrSupported1
                        }
                    )
            -- C: [P256, X25519]
            -- S: [group0]
            -- C: [P256, X25519]
            -- S: [group1]
            if group0 == group1
                -- 0-RTT is not allowed, so fallback to PreSharedKey
                then runTLS0RTT params1 PreSharedKey earlyData
                -- HRR but not allowed for 0-RTT
                else runTLSFailure params1 (tlsClient earlyData) tlsServer
  where
    tlsClient earlyData ctx = do
        handshake ctx
        sendData ctx $ L.fromStrict earlyData
        _ <- recvData ctx
        bye ctx
    tlsServer ctx = do
        handshake ctx
        _ <- recvData ctx
        bye ctx

-- The server has forgotten the session, so it answers 0-RTT with a full
-- handshake, and the client must check its certificate.
handshake13_0rtt_psk_rejected :: Bool -> IO ()
handshake13_0rtt_psk_rejected wantCert = do
    (cli, srv) <- generate arbitraryPairParams13
    let supported =
            defaultSupported
                { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                , supportedGroups = [X25519]
                , supportedGroupsTLS13 = [[X25519]]
                }
        params0 =
            ( cli{clientSupported = supported}
            , srv{serverSupported = supported, serverEarlyDataSize = 2048}
            )
    sessionRefs <- twoSessionRefs
    let params = setPairParamsSessionManagers (twoSessionManagers sessionRefs) params0
    runTLSSimple13 params FullHandshake

    sessionParams <- readClientSessionRef sessionRefs
    expectJust "session param should be Just" sessionParams
    writeIORef (snd sessionRefs) Nothing
    earlyData <- B.pack <$> generate (someWords8 256)
    let (pc, ps) = setPairParamsSessionResuming (fromJust sessionParams) params
        ps' =
            ps
                { serverWantClientCert = wantCert
                , serverHooks =
                    (serverHooks ps)
                        { onClientCertificate = \_ -> return CertificateUsageAccept
                        }
                }
    runTLS0RTT (pc{clientUseEarlyData = True}, ps') FullHandshake earlyData

-- RFC 9846 Section 4.2.10: a server that has forgotten the session skips
-- the early data, sent in records of the given lengths, up to a record's
-- | Early data beyond the max_early_data_size of the ticket waits for the
-- client's Finished, which a receive on another thread sends.  Without the
-- receive, a send giving up breaks the context.
data CapCase = CapAccepted | CapRejected | CapGivingUp deriving (Eq)

handshake13_0rtt_cap :: CapCase -> IO ()
handshake13_0rtt_cap cap = do
    (cli, srv) <- generate arbitraryPairParams13
    let params0 = fixGroupsX25519 (cli, srv{serverEarlyDataSize = 2048})
    sessionRefs <- twoSessionRefs
    let params = setPairParamsSessionManagers (twoSessionManagers sessionRefs) params0
    runTLSSimple13 params FullHandshake
    Just sessionParams <- readClientSessionRef sessionRefs
    let (pc, ps) = setPairParamsSessionResuming sessionParams params
        len = 10000
        dat = B.pack $ take len $ cycle [0 .. 255]
        -- the server accepts the PSK but rejects early data
        ps'
            | cap == CapRejected = ps{serverEarlyDataSize = 0}
            | otherwise = ps
        mode
            | cap == CapRejected = PreSharedKey
            | otherwise = RTT0
    r <- timeout 10000000 $
        withPairContext (pc{clientUseEarlyData = True}, ps') $ \(cctx, sctx) ->
            if cap == CapGivingUp
                then withAsync (handshake sctx >> recvData sctx) $ \_ -> do
                    handshake cctx
                    late <- STM.registerDelay 100000
                    sendDataWith cctx (L.fromStrict dat) (STM.readTVar late >>= STM.check)
                        `shouldReturn` Left ()
                    sendData cctx "x" `shouldThrow` anyException
                else do
                    concurrently_
                        ( do
                            handshake sctx
                            recvAll sctx len `shouldReturn` dat
                            sendData sctx "ok"
                        )
                        ( do
                            handshake cctx
                            concurrently_
                                (sendData cctx $ L.fromStrict dat)
                                (recvData cctx `shouldReturn` "ok")
                        )
                    minfo <- contextGetInformation cctx
                    (minfo >>= infoTLS13HandshakeMode) `shouldBe` Just mode
    r `shouldSatisfy` isJust
  where
    recvAll ctx n
        | n <= 0 = return ""
        | otherwise = do
            bs <- recvData ctx
            when (B.null bs) $ fail "EOF"
            (bs <>) <$> recvAll ctx (n - B.length bs)

-- worth since it accepts no early data itself.
handshake13_0rtt_skip :: [Int] -> Bool -> IO ()
handshake13_0rtt_skip lens ok = do
    (cli, srv) <- generate arbitraryPairParams13
    let params0 = fixGroupsX25519 (cli, srv{serverEarlyDataSize = 65536})
    sessionRefs <- twoSessionRefs
    let params = setPairParamsSessionManagers (twoSessionManagers sessionRefs) params0
    runTLSSimple13 params FullHandshake
    Just sessionParams <- readClientSessionRef sessionRefs
    writeIORef (snd sessionRefs) Nothing
    let (pc, ps) = setPairParamsSessionResuming sessionParams params
        chunks = [B.replicate n 0x61 | n <- lens]
        len = sum lens
    r <- timeout 10000000 $
        withPairContext (pc{clientUseEarlyData = True}, ps{serverEarlyDataSize = 0}) $
            \(cctx, sctx) ->
                if ok
                    then
                        concurrently_
                            ( do
                                handshake sctx
                                recvAll sctx len `shouldReturn` B.concat chunks
                                sendData sctx "ok"
                            )
                            ( do
                                handshake cctx
                                mapM_ (sendData cctx . L.fromStrict) chunks
                                recvData cctx `shouldReturn` "ok"
                            )
                    else
                        concurrently_
                            ((handshake sctx >> recvData sctx) `shouldThrow` tooMuch)
                            ( void
                                ( E.try
                                    (handshake cctx >> mapM_ (sendData cctx . L.fromStrict) chunks >> recvData cctx)
                                    :: IO (Either TLSException B.ByteString)
                                )
                            )
    r `shouldSatisfy` isJust
  where
    recvAll ctx n
        | n <= 0 = return ""
        | otherwise = do
            bs <- recvData ctx
            when (B.null bs) $ fail "EOF"
            (bs <>) <$> recvAll ctx (n - B.length bs)
    tooMuch (HandshakeFailed (Error_Protocol msg UnexpectedMessage)) = "too much" `isInfixOf` msg
    tooMuch (Terminated _ _ (Error_Protocol msg UnexpectedMessage)) = "too much" `isInfixOf` msg
    tooMuch _ = False

handshake13_ee_groups :: CSP13 -> IO ()
handshake13_ee_groups (CSP13 (cli, srv)) = do
    let -- The client prefers P256
        cliSupported = (clientSupported cli){supportedGroups = [P256, X25519]}
        -- The server prefers X25519
        svrSupported =
            (serverSupported srv)
                { supportedGroups = [X25519, P256]
                , supportedGroupsTLS13 = [[X25519, P256]]
                }
        params =
            ( cli{clientSupported = cliSupported}
            , srv{serverSupported = svrSupported}
            )
    (_, serverMessages) <- runTLSCapture13 params
    -- The server should tell X25519 in supported_groups in EE to client
    let isSupportedGroups (ExtensionRaw eid _) = eid == EID_SupportedGroups
        eeMessagesHaveExt =
            [ any isSupportedGroups exts
            | EncryptedExtensions13 exts <- serverMessages
            ]
    eeMessagesHaveExt `shouldBe` [True]

handshake13_ec :: CSP13 -> IO ()
handshake13_ec (CSP13 (cli, srv)) = do
    EC cgrps <- generate arbitrary
    EC sgrps <- generate arbitrary
    let cliSupported = (clientSupported cli){supportedGroups = cgrps}
        svrSupported =
            (serverSupported srv)
                { supportedGroups = sgrps
                , supportedGroupsTLS13 = [sgrps]
                }
        params =
            ( cli{clientSupported = cliSupported}
            , srv{serverSupported = svrSupported}
            )
    runTLSSimple13 params FullHandshake

handshake13_ffdhe :: CSP13 -> IO ()
handshake13_ffdhe (CSP13 (cli, srv)) = do
    FFDHE cgrps <- generate arbitrary
    FFDHE sgrps <- generate arbitrary
    let cliSupported = (clientSupported cli){supportedGroups = cgrps}
        svrSupported =
            (serverSupported srv)
                { supportedGroups = sgrps
                , supportedGroupsTLS13 = [sgrps]
                }
        params =
            ( cli{clientSupported = cliSupported}
            , srv{serverSupported = svrSupported}
            )
    runTLSSimple13 params FullHandshake

-- An all-zero X25519 public key decodes, but the shared secret computed
-- from it is all zero and is rejected.  The server must answer with
-- illegal_parameter, as it does for X25519 alone, rather than crash.
handshake13_x25519mlkem768_zero_x25519 :: IO ()
handshake13_x25519mlkem768_zero_x25519 = do
    CSP13 (cli, srv) <- generate arbitrary
    let cliSupported =
            (clientSupported cli){supportedGroups = [X25519MLKEM768]}
        svrSupported =
            (serverSupported srv)
                { supportedGroups = [X25519MLKEM768]
                , supportedGroupsTLS13 = [[X25519MLKEM768]]
                }
        params =
            ( cli{clientSupported = cliSupported}
            , srv{serverSupported = svrSupported}
            )
    withPairContextWith (id, id) params $ \(cctx, sctx) -> do
        contextHookSetHandshakeRecv sctx zeroX25519
        concurrently_
            (handshake sctx `shouldThrow` serverRejectedZeroX25519)
            (handshake cctx `shouldThrow` anyTLSException)
  where
    zeroX25519 (ClientHello ch) =
        pure $ ClientHello ch{chExtensions = map zeroKeyShare $ chExtensions ch}
    zeroX25519 hs = pure hs
    zeroKeyShare ext@(ExtensionRaw eid bs)
        | eid == EID_KeyShare
        , Just (KeyShareClientHello kses) <- extensionDecode MsgTClientHello bs =
            toExtensionRaw $ KeyShareClientHello $ map zeroEntry kses
        | otherwise = ext
    -- The ML-KEM-768 encapsulation key (1184 bytes) is followed by the
    -- X25519 public key (32 bytes).
    zeroEntry (KeyShareEntry grp key)
        | grp == X25519MLKEM768 =
            KeyShareEntry grp $ B.take 1184 key <> B.replicate 32 0
    zeroEntry kse = kse

-- RFC 9846 Section 4.3.8: the key shares appear in the order of
-- supported_groups.  FFDHE2048 is not in the default supported_groups.
-- | The server is interrupted while its first flight is being built, after
-- ServerHello is loaded: the client receives nothing.
handshake13_flight_async :: IO ()
handshake13_flight_async = do
    CSP13 (cli, srv) <- generate arbitrary
    let slow exts = threadDelay 10000000 >> return exts
        -- one group, so that there is no HelloRetryRequest
        params =
            ( cli{clientSupported = (clientSupported cli){supportedGroups = [X25519]}}
            , srv
                { serverSupported =
                    (serverSupported srv)
                        { supportedGroups = [X25519]
                        , supportedGroupsTLS13 = [[X25519]]
                        }
                , serverHooks = (serverHooks srv){onEncryptedExtensionsCreating = slow}
                }
            )
    received <- newIORef False
    withPairContextWith (id, id) params $ \(cctx, sctx) -> do
        contextHookSetHandshakeRecv cctx $ \h -> writeIORef received True >> return h
        contextHookSetHandshake13Recv cctx $ \h -> writeIORef received True >> return h
        withAsync (E.try (handshake cctx) :: IO (Either E.SomeException ())) $ \_ -> do
            timeout 300000 (handshake sctx) `shouldReturn` Nothing
            threadDelay 300000
    readIORef received `shouldReturn` False

handshake13_key_share_order :: ([Group] -> [Group]) -> IO ()
handshake13_key_share_order hook = do
    CSP13 (cli, srv) <- generate arbitrary
    let select = hook . onSelectKeyShareGroups defaultClientHooks
        params =
            ( cli
                { clientSupported =
                    (clientSupported cli){supportedGroups = supportedNamedGroups}
                , clientHooks = (clientHooks cli){onSelectKeyShareGroups = select}
                }
            , srv
                { serverSupported =
                    (serverSupported srv)
                        { supportedGroups = supportedNamedGroups
                        , supportedGroupsTLS13 = supportedGroupsTLS13 defaultSupported
                        }
                }
            )
    hellos <- newIORef []
    withPairContextWith (id, id) params $ \(cctx, sctx) -> do
        contextHookSetHandshakeRecv sctx $ \hs -> do
            case hs of
                ClientHello ch -> modifyIORef hellos (ch :)
                _ -> return ()
            return hs
        concurrently_ (handshake sctx) (handshake cctx)
    chs <- readIORef hellos
    chs `shouldNotBe` []
    forM_ chs $ \ch -> do
        let exts = chExtensions ch
            groups = case extensionLookup EID_SupportedGroups exts
                >>= extensionDecode MsgTClientHello of
                Just (SupportedGroups gs) -> gs
                Nothing -> []
            shares = case extensionLookup EID_KeyShare exts
                >>= extensionDecode MsgTClientHello of
                Just (KeyShareClientHello kses) -> map keyShareEntryGroup kses
                _ -> []
        shares `shouldNotBe` []
        shares `shouldSatisfy` (`isSubsequenceOf` groups)

serverRejectedZeroX25519 :: TLSException -> Bool
serverRejectedZeroX25519 (HandshakeFailed (Error_Protocol msg alert)) =
    msg == "invalid client X25519MLKEM768 public key"
        && alert == IllegalParameter
serverRejectedZeroX25519 _ = False

post_handshake_auth :: CSP13 -> IO ()
post_handshake_auth (CSP13 (clientParam, serverParam)) = do
    cred <- generate (arbitraryClientCredential TLS13)
    let clientParam' =
            clientParam
                { clientHooks =
                    (clientHooks clientParam)
                        { onCertificateRequest = \_ -> return $ Just cred
                        }
                }
        serverParam' =
            serverParam
                { serverHooks =
                    (serverHooks serverParam)
                        { onClientCertificate = validateChain cred
                        }
                }
    if isCredentialDSA cred
        then runTLSFailure (clientParam', serverParam') hsClient hsServer
        else runTLSSuccess (clientParam', serverParam') hsClient hsServer
  where
    validateChain cred chain
        | chain == fst cred = return CertificateUsageAccept
        | otherwise = return (CertificateUsageReject CertificateRejectUnknownCA)
    hsClient ctx = do
        handshake ctx
        sendData ctx "request 1"
        recvDataAssert ctx "response 1"
        sendData ctx "request 2"
        recvDataAssert ctx "response 2"
    hsServer ctx = do
        handshake ctx
        recvDataAssert ctx "request 1"
        _ <- requestCertificateSync ctx -- single request
        sendData ctx "response 1"
        recvDataAssert ctx "request 2"
        _ <- requestCertificateSync ctx
        _ <- requestCertificateSync ctx -- two simultaneously
        sendData ctx "response 2"

-- | After a rejected certificate, the alert has closed the connection.
post_handshake_auth_sync_fail :: IO ()
post_handshake_auth_sync_fail = do
    params <- generate arbitraryPairParams13
    cred <- generate arbitraryPHACredential
    withPairContext (phaParams False cred params) $ \(cCtx, sCtx) ->
        concurrently_ (hsServer sCtx) (hsClient cCtx)
  where
    hsClient ctx = do
        handshake ctx
        sendData ctx "request 1"
        void (recvData ctx) `shouldThrow` anyTLSException
    hsServer ctx = do
        handshake ctx
        recvDataAssert ctx "request 1"
        void (requestCertificateSync ctx) `shouldThrow` anyTLSException
        sendData ctx "response 1" `shouldThrow` anyTLSException

type PairParams = (ClientParams, ServerParams)

-- | Client and server parameters for post-handshake authentication with
-- the credential, which the server accepts or rejects.
phaParams :: Bool -> Credential -> PairParams -> PairParams
phaParams accept cred (clientParam, serverParam) =
    ( clientParam
        { clientHooks =
            (clientHooks clientParam)
                { onCertificateRequest = \_ -> return $ Just cred
                }
        }
    , serverParam
        { serverHooks =
            (serverHooks serverParam)
                { onClientCertificate = \_ -> return usage
                }
        }
    )
  where
    usage
        | accept = CertificateUsageAccept
        | otherwise = CertificateUsageReject CertificateRejectUnknownCA

-- DSA cannot sign in TLS 1.3.
arbitraryPHACredential :: Gen Credential
arbitraryPHACredential =
    arbitraryClientCredential TLS13 `suchThat` (not . isCredentialDSA)

-- | The server requests a certificate without waiting.  The client has
-- sent "request 2" before it sees the request; the server's 'recvData'
-- delivers it and later processes the response.
post_handshake_auth_async :: CSP13 -> IO ()
post_handshake_auth_async (CSP13 params) = do
    cred <- generate arbitraryPHACredential
    runTLSSuccess (phaParams True cred params) hsClient (hsServer cred)
  where
    hsClient ctx = do
        handshake ctx
        sendData ctx "request 1"
        sendData ctx "request 2"
        recvDataAssert ctx "response 1"
        sendData ctx "request 3"
        recvDataAssert ctx "response 3"
    hsServer cred ctx = do
        handshake ctx
        recvDataAssert ctx "request 1"
        check <- requestCertificateAsync ctx
        -- only one request may be pending
        check' <- requestCertificateAsync ctx
        check' False `shouldReturn` PHAUnavailable
        sendData ctx "response 1"
        recvDataAssert ctx "request 2"
        recvDataAssert ctx "request 3"
        check False `shouldReturn` PHAAccepted (fst cred)
        getClientCertificateChain ctx `shouldReturn` Just (fst cred)
        sendData ctx "response 3"

-- | Another thread waits for the result while the server keeps reading.
-- With a rejected certificate, the server's 'recvData' fails and so does
-- the waiting thread.
post_handshake_auth_async_wait :: Bool -> IO ()
post_handshake_auth_async_wait accept = do
    params <- generate arbitraryPairParams13
    cred <- generate arbitraryPHACredential
    let params' = phaParams accept cred params
    if accept
        then runTLSSuccess params' hsClient (hsServer cred)
        else withPairContext params' $ \(cCtx, sCtx) ->
            concurrently_ (hsServer cred sCtx) (hsClient cCtx)
  where
    hsClient ctx = do
        handshake ctx
        sendData ctx "request 1"
        recvDataAssert ctx "response 1"
        sendData ctx "request 2"
        if accept
            then recvDataAssert ctx "response 2"
            else void (recvData ctx) `shouldThrow` anyTLSException
    hsServer cred ctx = do
        handshake ctx
        recvDataAssert ctx "request 1"
        check <- requestCertificateAsync ctx
        result <- newEmptyMVar
        _ <- forkIO $ check True >>= putMVar result
        sendData ctx "response 1"
        if accept
            then do
                recvDataAssert ctx "request 2"
                takeMVar result `shouldReturn` PHAAccepted (fst cred)
                sendData ctx "response 2"
            else do
                void (recvData ctx) `shouldThrow` anyTLSException
                takeMVar result >>= (`shouldSatisfy` isFailed)
    isFailed (PHAFailed _) = True
    isFailed _ = False

-- | The transport breaks while a response is pending: the waiter fails
-- instead of blocking forever.
post_handshake_auth_async_reset :: IO ()
post_handshake_auth_async_reset = do
    params <- generate arbitraryPairParams13
    cred <- generate arbitraryPHACredential
    let (cParams, sParams) = phaParams True cred params
    pipe <- newPipe
    _ <- runPipe pipe
    broken <- newIORef False
    let noop = return ()
        sRecv n = do
            b <- readIORef broken
            if b then ioError (userError "reset") else readPipeS pipe n
        cBackend = Backend noop noop (writePipeC pipe) (readPipeC pipe)
        sBackend = Backend noop noop (writePipeS pipe) sRecv
    cCtx <- contextNew cBackend cParams
    sCtx <- contextNew sBackend sParams
    concurrently_ (handshake cCtx) (handshake sCtx)
    check <- requestCertificateAsync sCtx
    writeIORef broken True
    void (recvData sCtx) `shouldThrow` anyIOException
    timeout 1000000 (check True) >>= (`shouldSatisfy` isFailed)
  where
    isFailed (Just (PHAFailed _)) = True
    isFailed _ = False

-- | A receive is interrupted by an exception inside a record while a
-- response is pending: the waiter fails instead of blocking forever.
post_handshake_auth_async_interrupted :: IO ()
post_handshake_auth_async_interrupted = do
    params <- generate arbitraryPairParams13
    cred <- generate arbitraryPHACredential
    let (cParams, sParams) = phaParams True cred params
    pipe <- newPipe
    _ <- runPipe pipe
    broken <- newIORef False
    let noop = return ()
        -- only the body of a record, never its 5-byte header
        sRecv n = do
            b <- readIORef broken
            if b && n /= 5 then E.throwIO (E.ErrorCall "interrupted") else readPipeS pipe n
        cBackend = Backend noop noop (writePipeC pipe) (readPipeC pipe)
        sBackend = Backend noop noop (writePipeS pipe) sRecv
    cCtx <- contextNew cBackend cParams
    sCtx <- contextNew sBackend sParams
    concurrently_ (handshake cCtx) (handshake sCtx)
    check <- requestCertificateAsync sCtx
    writeIORef broken True
    sendData cCtx "request"
    void (recvData sCtx) `shouldThrow` errorCall "interrupted"
    timeout 1000000 (check True) >>= (`shouldSatisfy` isFailed)
  where
    isFailed (Just (PHAFailed _)) = True
    isFailed _ = False

-- | The server says bye while a response is pending and nobody reads: the
-- waiter fails instead of blocking forever.
post_handshake_auth_async_bye :: IO ()
post_handshake_auth_async_bye = do
    params <- generate arbitraryPairParams13
    cred <- generate arbitraryPHACredential
    withPairContext (phaParams True cred params) $ \(cCtx, sCtx) -> do
        concurrently_ (handshake cCtx) (handshake sCtx)
        check <- requestCertificateAsync sCtx
        bye sCtx
        timeout 1000000 (check True) >>= (`shouldSatisfy` isFailed)
  where
    isFailed (Just (PHAFailed _)) = True
    isFailed _ = False

-- | The server says bye while a response is pending and keeps reading: the
-- response, arriving after the waiter has failed, does not block the reader.
post_handshake_auth_async_bye_read :: IO ()
post_handshake_auth_async_bye_read = do
    params <- generate arbitraryPairParams13
    cred <- generate arbitraryPHACredential
    withPairContext (phaParams True cred params) $ \(cCtx, sCtx) -> do
        concurrently_ (handshake cCtx) (handshake sCtx)
        check <- requestCertificateAsync sCtx
        bye sCtx
        timeout 1000000 (check True) >>= (`shouldSatisfy` isFailed)
        -- The client answers the request, then sees close_notify.
        timeout 2000000 (recvData cCtx) `shouldReturn` Just ""
        timeout 2000000 (recvData sCtx) `shouldReturn` Just ""
  where
    isFailed (Just (PHAFailed _)) = True
    isFailed _ = False

-- | The waiter gives up while the client has not read the request.  After
-- the response, the known result wins over the give-up, which has fired.
post_handshake_auth_async_with :: IO ()
post_handshake_auth_async_with = do
    params <- generate arbitraryPairParams13
    cred <- generate arbitraryPHACredential
    withPairContext (phaParams True cred params) $ \(cCtx, sCtx) -> do
        concurrently_ (handshake cCtx) (handshake sCtx)
        tv <- STM.registerDelay 100000
        Right wait <- requestCertificateAsyncWith sCtx (STM.readTVar tv >>= STM.check)
        wait `shouldReturn` Left ()
        -- the client answers the request while receiving
        sendData sCtx "response"
        recvDataAssert cCtx "response"
        sendData cCtx "request"
        recvDataAssert sCtx "request"
        wait `shouldReturn` Right (PHAAccepted (fst cred))

-- | The client's Finished is held back after its CertificateVerify has been
-- verified.  Until Finished arrives, the result is pending and the chain is
-- not committed.
post_handshake_auth_async_finished :: IO ()
post_handshake_auth_async_finished = do
    params <- generate arbitraryPairParams13
    cred <- generate arbitraryPHACredential
    let (clientParam, serverParam) = phaParams True cred params
        params' = (clientParam, serverParam{serverWantClientCert = False})
    armed <- newIORef False
    held <- newEmptyMVar
    cvSeen <- newEmptyMVar
    withPairContextWith (holdLastRecord armed held, id) params' $ \(cCtx, sCtx) -> do
        contextHookSetHandshake13Recv sCtx $ \h -> do
            case h of
                CertVerify13{} -> putMVar cvSeen ()
                _ -> return ()
            return h
        concurrently_ (hsServer cred held cvSeen sCtx) (hsClient armed cCtx)
  where
    hsClient armed ctx = do
        handshake ctx
        writeIORef armed True
        sendData ctx "request 1"
        recvDataAssert ctx "response 1"
        recvDataAssert ctx "response 2"
        sendData ctx "request 2"
    hsServer cred held cvSeen ctx = do
        handshake ctx
        recvDataAssert ctx "request 1"
        check <- requestCertificateAsync ctx
        sendData ctx "response 1"
        received <- newEmptyMVar
        _ <- forkIO $ recvData ctx >>= putMVar received
        _ <- takeMVar cvSeen
        threadDelay 100000 -- for CertificateVerify to be processed
        check False `shouldReturn` PHAPending
        getClientCertificateChain ctx `shouldReturn` Nothing
        _ <- join $ takeMVar held
        check True `shouldReturn` PHAAccepted (fst cred)
        getClientCertificateChain ctx `shouldReturn` Just (fst cred)
        sendData ctx "response 2"
        takeMVar received `shouldReturn` "request 2"

-- | Once armed, hold back the last record of the next write of several
-- records, and leave the action that sends it.
holdLastRecord :: IORef Bool -> MVar (IO ()) -> Backend -> Backend
holdLastRecord armed held be =
    be
        { backendSend = \bs -> do
            arm <- readIORef armed
            case records bs of
                rs@(_ : _ : _) | arm -> do
                    writeIORef armed False
                    backendSend be $ B.concat $ init rs
                    putMVar held $ backendSend be $ last rs
                _ -> backendSend be bs
        }
  where
    records bs
        | B.length bs < 5 = [bs | not (B.null bs)]
        | otherwise =
            let len = fromIntegral (B.index bs 3) * 256 + fromIntegral (B.index bs 4)
                (r, rest) = B.splitAt (5 + len) bs
             in r : records rest

-- | After sending a Certificate message, a TLS 1.3 client peeks for a
-- client-authentication alert with a deadline of a few RTTs.  That peek must
-- not abandon a record it has already started reading: the record layer has no
-- receive buffer, so the bytes consumed for the record header would be lost and
-- the caller's next 'recvData' would decode part of a record body as a header.
--
-- Here the server's first write is one full-size record whose body is made to
-- arrive late, so the peek does hit its deadline with the header already
-- consumed.  Before the fix this failed with
-- @Error_Protocol "record exceeding maximum size" RecordOverflow@.
handshake13_client_auth_slow_record :: IO ()
handshake13_client_auth_slow_record = do
    (clientParam, serverParam) <- generate arbitraryPairParams13
    cred <- generate (arbitraryClientCredential TLS13)
    let clientParam' =
            clientParam
                { clientHooks =
                    (clientHooks clientParam)
                        { onCertificateRequest = \_ -> return $ Just cred
                        }
                }
        serverParam' =
            serverParam
                { serverWantClientCert = True
                , serverHooks =
                    (serverHooks serverParam)
                        { onClientCertificate = \_ -> return CertificateUsageAccept
                        }
                }
        payload = B.replicate 16384 65
    withPairContextWith (delayBigReads, id) (clientParam', serverParam') $
        \(cCtx, sCtx) ->
            concurrently_
                ( do
                    handshake sCtx
                    sendData sCtx $ L.fromStrict payload
                )
                ( do
                    handshake cCtx
                    recvData cCtx `shouldReturn` payload
                )
  where
    -- Only the body of the big record is held back; every handshake record is
    -- far smaller than this threshold and so arrives immediately.
    delayBigReads be =
        be
            { backendRecv = \n -> do
                when (n > 4096) $ threadDelay 300000
                backendRecv be n
            }

-- A protected record too short for the cipher cannot be deprotected, which
-- RFC 5246 Section 7.2.2 and RFC 8446 Section 5.2 answer with
-- bad_record_mac.  The client's first application data record is cut down
-- to a single byte of ciphertext on its way to the server.
short_record_bad_record_mac :: Version -> Cipher -> IO ()
short_record_bad_record_mac version cipher = do
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                ([version], [version])
                ([cipher], [cipher])
    armed <- newIORef False
    let truncateRecord be =
            be
                { backendSend = \bs -> do
                    cut <- readIORef armed
                    if cut && B.length bs > 6 && B.head bs == 23
                        then do
                            writeIORef armed False
                            backendSend be $ B.take 3 bs <> B.pack [0, 1] <> B.take 1 (B.drop 5 bs)
                        else backendSend be bs
                }
    withPairContextWith (truncateRecord, id) (clientParam, serverParam) $
        \(cctx, sctx) ->
            concurrently_
                ( do
                    handshake sctx
                    recvData sctx `shouldThrow` serverRejectedShortRecord
                )
                ( do
                    handshake cctx
                    writeIORef armed True
                    sendData cctx "hello"
                    void (E.try (recvData cctx) :: IO (Either E.SomeException B.ByteString))
                )

-- RFC 8446 Section 5: once keys are in use, only ChangeCipherSpec may come
-- in clear.  An injected close_notify must not read as an orderly close.
plaintext_alert13_rejected :: IO ()
plaintext_alert13_rejected = do
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                ([TLS13], [TLS13])
                ([cipher13_AES_128_GCM_SHA256], [cipher13_AES_128_GCM_SHA256])
    armed <- newIORef False
    let injectAlert be =
            be
                { backendSend = \bs -> do
                    inject <- readIORef armed
                    if inject && B.take 1 bs == B.singleton 23
                        then do
                            writeIORef armed False
                            backendSend be $ B.pack [21, 3, 3, 0, 2, 1, 0]
                        else backendSend be bs
                }
    withPairContextWith (injectAlert, id) (clientParam, serverParam) $
        \(cctx, sctx) ->
            concurrently_
                ( do
                    handshake sctx
                    recvData sctx `shouldThrow` rejectedPlaintextAlert
                )
                ( do
                    handshake cctx
                    writeIORef armed True
                    sendData cctx "hello"
                    void (E.try (recvData cctx) :: IO (Either E.SomeException B.ByteString))
                )

rejectedPlaintextAlert :: TLSException -> Bool
rejectedPlaintextAlert (Terminated _ _ (Error_Protocol _ UnexpectedMessage)) = True
rejectedPlaintextAlert _ = False

-- A ChangeCipherSpec ahead of the client's second flight, before the server
-- has the keys to switch to.  The handshake would refuse it anyway; this
-- keeps the record layer from switching to keys that do not exist.
early_ccs12_rejected :: IO ()
early_ccs12_rejected = do
    let cipher = cipher_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                ([TLS12], [TLS12])
                ([cipher], [cipher])
    sent <- newIORef (0 :: Int)
    let injectCCS be =
            be
                { backendSend = \bs -> do
                    n <- readIORef sent
                    writeIORef sent (n + 1)
                    -- The first send is ClientHello.
                    when (n == 1) $ backendSend be $ B.pack [20, 3, 3, 0, 1, 1]
                    backendSend be bs
                }
    withPairContextWith (injectCCS, id) (clientParam, serverParam) $
        \(cctx, sctx) ->
            concurrently_
                (handshake sctx `shouldThrow` rejectedAsUnexpected)
                (void (E.try (handshake cctx) :: IO (Either E.SomeException ())))

serverRejectedShortRecord :: TLSException -> Bool
serverRejectedShortRecord (Terminated _ _ (Error_Protocol _ BadRecordMac)) = True
serverRejectedShortRecord _ = False

-- The first handshake message a server receives must be a ClientHello; any
-- other is out of order and answered with unexpected_message (RFC 8446
-- Section 4), whatever its body would decode to.  The handshake type of the
-- client's first record is replaced on its way to the server.
server_first_message_unexpected :: Word8 -> IO ()
server_first_message_unexpected ty = do
    (clientParam, serverParam) <- generate arbitrary
    armed <- newIORef True
    let retype be =
            be
                { backendSend = \bs -> do
                    first <- atomicModifyIORef' armed (\a -> (False, a))
                    if first && B.length bs > 5 && B.head bs == 22
                        then backendSend be $ B.take 5 bs <> B.singleton ty <> B.drop 6 bs
                        else backendSend be bs
                }
    withPairContextWith (retype, id) (clientParam, serverParam) $ \(cctx, sctx) ->
        concurrently_
            (handshake sctx `shouldThrow` serverRejectedUnexpectedFirst)
            (handshake cctx `shouldThrow` anyTLSException)

-- ChangeCipherSpec comes between complete handshake messages (RFC 5246
-- Section 7.1), and a server has no handshake state before its first
-- ClientHello (CVE-2004-0079).  The client's first record is split after
-- the given number of bytes of its body, and a ChangeCipherSpec record is
-- sent in between; with 0 it is sent before the whole ClientHello.
server_ccs_interleaved :: Int -> IO ()
server_ccs_interleaved n = do
    (clientParam, serverParam) <- generate arbitrary
    armed <- newIORef True
    let interleave be =
            be
                { backendSend = \bs -> do
                    first <- atomicModifyIORef' armed (\a -> (False, a))
                    if first && B.length bs > 5 + n && B.head bs == 22
                        then do
                            let (hdr, body) = B.splitAt 5 bs
                                (body1, body2) = B.splitAt n body
                                record b = B.take 3 hdr <> encodeWord16 (fromIntegral $ B.length b) <> b
                                ccs = B.pack [20, 3, 3, 0, 1, 1]
                            if n == 0
                                then backendSend be $ ccs <> bs
                                else backendSend be $ record body1 <> ccs <> record body2
                        else backendSend be bs
                }
    withPairContextWith (interleave, id) (clientParam, serverParam) $ \(cctx, sctx) ->
        concurrently_
            (handshake sctx `shouldThrow` serverRejectedUnexpectedFirst)
            (handshake cctx `shouldThrow` anyTLSException)

-- An unknown record type is answered with unexpected_message (RFC 8446
-- Section 5).  The type of the client's first record is replaced; with a
-- length larger than what follows, as an SSLv2 ClientHello reads when taken
-- for a TLS record header, the server must answer from the header alone
-- rather than wait for a body that never comes.  A length of 0 keeps the
-- original one.
server_first_record_type_unexpected :: Word8 -> Word16 -> IO ()
server_first_record_type_unexpected ty len = do
    (clientParam, serverParam) <- generate arbitrary
    armed <- newIORef True
    let retype be =
            be
                { backendSend = \bs -> do
                    first <- atomicModifyIORef' armed (\a -> (False, a))
                    if first && B.length bs > 5 && B.head bs == 22
                        then do
                            let lenBytes
                                    | len == 0 = B.take 2 (B.drop 3 bs)
                                    | otherwise =
                                        B.pack [fromIntegral (len `div` 256), fromIntegral (len `mod` 256)]
                            backendSend be $
                                B.singleton ty <> B.take 2 (B.drop 1 bs) <> lenBytes <> B.drop 5 bs
                        else backendSend be bs
                }
    r <- timeout 5000000 $
        withPairContextWith (retype, id) (clientParam, serverParam) $ \(cctx, sctx) ->
            concurrently_
                (handshake sctx `shouldThrow` serverRejectedUnexpectedFirst)
                (handshake cctx `shouldThrow` anyTLSException)
    r `shouldSatisfy` isJust

-- RFC 8446 Section 5.1: handshake messages MUST NOT be interleaved with
-- other record types.  After the handshake the client sends a record holding
-- only the first two bytes of a KeyUpdate and then a record of application
-- data.
handshake13_interleaved_app_data :: IO ()
handshake13_interleaved_app_data =
    serverRefusesProtected13 [(22, B.pack [24, 0]), (23, "hello")]

-- RFC 9846 Section 6.2: a handshake message that nothing expects after the
-- handshake is unexpected_message.  The client sends a Finished and then a
-- record of application data.
handshake13_unexpected_post_handshake :: IO ()
handshake13_unexpected_post_handshake =
    serverRefusesProtected13 [(22, finished), (23, "hello")]
  where
    finished = B.pack [20, 0, 0, 32] <> B.replicate 32 0

-- RFC 9846 Section 6: the level of an alert is ignored.  A handshake_failure
-- at the warning level is an error alert, which the server reports without
-- answering.  A close_notify at the fatal level closes the connection.
handshake13_warning_error_alert :: IO ()
handshake13_warning_error_alert =
    clientSendsProtected13
        [(21, B.pack [1, 40])]
        (\sctx -> recvData sctx `shouldThrow` receivedAlert HandshakeFailure)
        (\_ -> return ())
  where
    receivedAlert ad (Terminated True _ (Error_Protocol _ ad')) = ad == ad'
    receivedAlert _ _ = False

handshake13_fatal_close_notify :: IO ()
handshake13_fatal_close_notify =
    clientSendsProtected13
        [(21, B.pack [2, 0])]
        (\sctx -> recvData sctx `shouldReturn` "")
        (\_ -> return ())

-- The server must not deliver the data and must answer with
-- unexpected_message.
serverRefusesProtected13 :: [(Word8, B.ByteString)] -> IO ()
serverRefusesProtected13 records =
    clientSendsProtected13 records serverSide clientSide
  where
    serverSide sctx = do
        r <- E.try (recvData sctx) :: IO (Either TLSException B.ByteString)
        case r of
            Right d -> expectationFailure $ "server delivered " ++ show d
            Left _ -> return ()
    clientSide cctx = recvData cctx `shouldThrow` peerSentUnexpected

-- After the handshake the client sends records of these inner types and
-- contents, protected under its application traffic secret.  Then each side
-- checks what it receives.
clientSendsProtected13
    :: [(Word8, B.ByteString)] -> (Context -> IO ()) -> (Context -> IO ()) -> IO ()
clientSendsProtected13 records serverSide clientSide = do
    let cipher = cipher13_AES_128_GCM_SHA256
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                ([TLS13], [TLS13])
                ([cipher], [cipher])
    secretRef <- newIORef Nothing
    sendRef <- newIORef (\_ -> return ())
    let logKey line = case words line of
            ["CLIENT_TRAFFIC_SECRET_0", _, h] -> writeIORef secretRef (Just h)
            _ -> return ()
        clientParam' =
            clientParam
                { clientDebug = (clientDebug clientParam){debugKeyLogger = logKey}
                }
        -- remember the raw sender so that records can be written by hand
        capture be =
            be
                { backendSend = \bs -> do
                    writeIORef sendRef (backendSend be)
                    backendSend be bs
                }
    withPairContextWith (capture, id) (clientParam', serverParam) $ \(cctx, sctx) ->
        concurrently_
            (handshake sctx >> serverSide sctx)
            ( do
                handshake cctx
                Just h <- readIORef secretRef
                send <- readIORef sendRef
                let secret = BA.convert (unhex h) :: BA.ScrubbedBytes
                    key = hkdfExpandLabel SHA256 secret "key" "" 16 :: B.ByteString
                    iv = hkdfExpandLabel SHA256 secret "iv" "" 12 :: B.ByteString
                sequence_
                    [ send $ protect13 key iv sqn ty content
                    | (sqn, (ty, content)) <- zip [0 ..] records
                    ]
                clientSide cctx
            )
  where
    unhex [] = B.empty
    unhex (a : b : rest) = B.cons (read ['0', 'x', a, b]) (unhex rest)
    unhex _ = error "unhex"

-- RFC 9846 Section 5: a protected change_cipher_spec is unexpected_message,
-- not dropped like one in clear.  The client puts one, under its handshake
-- traffic secret, before its Finished, and never sends a CCS in clear.  The
-- Finished then has the wrong sequence number: a server dropping the CCS
-- would fail with bad_record_mac.
handshake13_protected_ccs :: IO ()
handshake13_protected_ccs = do
    let cipher = cipher13_AES_128_GCM_SHA256
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                ([TLS13], [TLS13])
                ([cipher], [cipher])
    secretRef <- newIORef Nothing
    injected <- newIORef False
    let logKey line = case words line of
            ["CLIENT_HANDSHAKE_TRAFFIC_SECRET", _, h] -> writeIORef secretRef (Just h)
            _ -> return ()
        clientParam' =
            clientParam
                { clientDebug = (clientDebug clientParam){debugKeyLogger = logKey}
                }
        inject be =
            be
                { backendSend = \bs -> do
                    done <- readIORef injected
                    msecret <- readIORef secretRef
                    -- the CCS in clear is never sent
                    let rs = filter ((/= 20) . B.head) $ records bs
                    case (done, msecret, break ((== 23) . B.head) rs) of
                        (False, Just h, (clear, protected@(_ : _))) -> do
                            writeIORef injected True
                            let secret = BA.convert (unhex h) :: BA.ScrubbedBytes
                                key = hkdfExpandLabel SHA256 secret "key" "" 16 :: B.ByteString
                                iv = hkdfExpandLabel SHA256 secret "iv" "" 12 :: B.ByteString
                                ccs = protect13 key iv 0 20 (B.singleton 1)
                            backendSend be $ B.concat (clear ++ ccs : protected)
                        _ -> backendSend be $ B.concat rs
                }
    withPairContextWith (inject, id) (clientParam', serverParam) $ \(cctx, sctx) ->
        concurrently_
            (handshake sctx `shouldThrow` refusedFor UnexpectedMessage "change_cipher_spec")
            (void (E.try (handshake cctx >> recvData cctx) :: IO (Either TLSException B.ByteString)))
    readIORef injected `shouldReturn` True
  where
    unhex [] = B.empty
    unhex (a : b : rest) = B.cons (read ['0', 'x', a, b]) (unhex rest)
    unhex _ = error "unhex"
    records bs
        | B.length bs < 5 = []
        | otherwise =
            let len = fromIntegral (B.index bs 3) * 256 + fromIntegral (B.index bs 4)
                (r, rest) = B.splitAt (5 + len) bs
             in r : records rest

-- RFC 9846 Section 5.1: the messages before a key change must end their
-- record.  The record holding the ClientHello (the client's first) gets a
-- copy of it, or that holding the ServerHello (the server's first) gets a
-- Finished-shaped message.
handshake13_trailing_after_hello :: Bool -> IO ()
handshake13_trailing_after_hello afterCH = do
    (clientParam, serverParam) <- generate arbitraryPairParams13
    let params = fixGroupsX25519 (clientParam, serverParam)
    ref <- newIORef False
    let wraps
            | afterCH = (appendToFirstRecord ref id, id)
            | otherwise = (id, appendToFirstRecord ref (const trailingFinished))
    r <- timeout 10000000 $
        withPairContextWith wraps params $ \(cctx, sctx) ->
            if afterCH
                then
                    concurrently_
                        (handshake sctx `shouldThrow` rejectedAsUnexpected)
                        (void (E.try (handshake cctx) :: IO (Either TLSException ())))
                else
                    concurrently_
                        ( void
                            (E.try (handshake sctx >> recvData sctx) :: IO (Either TLSException B.ByteString))
                        )
                        (handshake cctx `shouldThrow` rejectedAsUnexpected)
    r `shouldSatisfy` isJust
    readIORef ref `shouldReturn` True

-- As above, for the plaintext ServerHello that the client takes in its
-- receive loop after sending early data.
handshake13_0rtt_trailing_after_server_hello :: IO ()
handshake13_0rtt_trailing_after_server_hello = do
    (cli, srv) <- generate arbitraryPairParams13
    let params0 = fixGroupsX25519 (cli, srv{serverEarlyDataSize = 2048})
    sessionRefs <- twoSessionRefs
    let params = setPairParamsSessionManagers (twoSessionManagers sessionRefs) params0
    runTLSSimple13 params FullHandshake
    Just sessionParams <- readClientSessionRef sessionRefs
    let (pc, ps) = setPairParamsSessionResuming sessionParams params
    ref <- newIORef False
    r <- timeout 10000000
        $ withPairContextWith
            (id, appendToFirstRecord ref (const trailingFinished))
            (pc{clientUseEarlyData = True}, ps)
        $ \(cctx, sctx) ->
            concurrently_
                ( void
                    (E.try (handshake sctx >> recvData sctx) :: IO (Either TLSException B.ByteString))
                )
                ( do
                    handshake cctx
                    sendData cctx "early"
                    recvData cctx `shouldThrow` notAligned
                )
    r `shouldSatisfy` isJust
    readIORef ref `shouldReturn` True
  where
    notAligned (HandshakeFailed (Error_Protocol msg UnexpectedMessage)) =
        "not aligned" `isInfixOf` msg
    notAligned _ = False

-- After the handshake the client sends, protected under its application
-- traffic secret, a record holding a KeyUpdate and a Finished-shaped message,
-- and then application data under the same secret.
handshake13_trailing_after_key_update :: IO ()
handshake13_trailing_after_key_update = do
    let cipher = cipher13_AES_128_GCM_SHA256
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                ([TLS13], [TLS13])
                ([cipher], [cipher])
    secretRef <- newIORef Nothing
    sendRef <- newIORef (\_ -> return ())
    let logKey line = case words line of
            ["CLIENT_TRAFFIC_SECRET_0", _, h] -> writeIORef secretRef (Just h)
            _ -> return ()
        clientParam' =
            clientParam
                { clientDebug = (clientDebug clientParam){debugKeyLogger = logKey}
                }
        capture be =
            be
                { backendSend = \bs -> do
                    writeIORef sendRef (backendSend be)
                    backendSend be bs
                }
    r <- timeout 10000000 $
        withPairContextWith (capture, id) (clientParam', serverParam) $ \(cctx, sctx) ->
            concurrently_
                (handshake sctx >> (recvData sctx `shouldThrow` anyTLSException))
                ( do
                    handshake cctx
                    Just h <- readIORef secretRef
                    send <- readIORef sendRef
                    let secret = BA.convert (unhexBytes h) :: BA.ScrubbedBytes
                        key = hkdfExpandLabel SHA256 secret "key" "" 16 :: B.ByteString
                        iv = hkdfExpandLabel SHA256 secret "iv" "" 12 :: B.ByteString
                        keyUpdate = B.pack [24, 0, 0, 1, 0]
                    send $ protect13 key iv 0 22 (keyUpdate <> trailingFinished)
                    send $ protect13 key iv 1 23 "hello"
                    recvData cctx `shouldThrow` peerSentUnexpected
                )
    r `shouldSatisfy` isJust

-- RFC 9846 Section 5.5: with two records allowed under a set of keys, the
-- client updates its keys before the third and the fifth of five records.
-- The server counts the KeyUpdates it receives.
handshake13_key_usage_limit :: IO ()
handshake13_key_usage_limit = do
    (clientParam, serverParam) <- generate arbitraryPairParams13
    let clientParam' =
            clientParam
                { clientShared =
                    (clientShared clientParam)
                        { sharedLimit = defaultLimit{limitRecordsPerKey = Just 2}
                        }
                }
        msgs = ["a", "b", "c", "d", "e"]
    updates <- newIORef (0 :: Int)
    let count h = do
            case h of
                KeyUpdate13 _ -> modifyIORef' updates (+ 1)
                _ -> return ()
            return h
    withPairContext (clientParam', serverParam) $ \(cctx, sctx) ->
        concurrently_
            ( do
                handshake sctx
                contextHookSetHandshake13Recv sctx count
                mapM_ (\m -> recvData sctx `shouldReturn` m) msgs
            )
            (handshake cctx >> mapM_ (sendData cctx . L.fromStrict) msgs)
    readIORef updates `shouldReturn` 2

-- RFC 9846 Section 4.6.3: a peer that gets several KeyUpdates with
-- update_requested while it sends nothing answers them once.  The server
-- asks twice, and after the client's data once more.  It counts the
-- KeyUpdates it receives.
handshake13_single_key_update_response :: IO ()
handshake13_single_key_update_response = do
    (clientParam, serverParam) <- generate arbitraryPairParams13
    updates <- newIORef (0 :: Int)
    let count h = do
            case h of
                KeyUpdate13 _ -> modifyIORef' updates (+ 1)
                _ -> return ()
            return h
    withPairContext (clientParam, serverParam) $ \(cctx, sctx) ->
        concurrently_
            ( do
                handshake sctx
                contextHookSetHandshake13Recv sctx count
                updateKey sctx TwoWay `shouldReturn` True
                updateKey sctx TwoWay `shouldReturn` True
                sendData sctx "hello"
                recvData sctx `shouldReturn` "x"
                readIORef updates `shouldReturn` 1
                updateKey sctx TwoWay `shouldReturn` True
                sendData sctx "again"
                recvData sctx `shouldReturn` "y"
            )
            ( do
                handshake cctx
                recvData cctx `shouldReturn` "hello"
                sendData cctx "x"
                recvData cctx `shouldReturn` "again"
                sendData cctx "y"
            )
    readIORef updates `shouldReturn` 2

-- Early data cannot update the keys, so it is refused at the limit.
handshake13_0rtt_key_usage_limit :: IO ()
handshake13_0rtt_key_usage_limit = do
    (cli, srv) <- generate arbitraryPairParams13
    let params0 = fixGroupsX25519 (cli, srv{serverEarlyDataSize = 2048})
    sessionRefs <- twoSessionRefs
    let params = setPairParamsSessionManagers (twoSessionManagers sessionRefs) params0
    runTLSSimple13 params FullHandshake
    Just sessionParams <- readClientSessionRef sessionRefs
    let (pc, ps) = setPairParamsSessionResuming sessionParams params
        pc' =
            pc
                { clientUseEarlyData = True
                , clientShared =
                    (clientShared pc){sharedLimit = defaultLimit{limitRecordsPerKey = Just 0}}
                }
    r <- timeout 10000000 $
        withPairContext (pc', ps) $ \(cctx, sctx) ->
            concurrently_
                ( void
                    (E.try (handshake sctx >> recvData sctx) :: IO (Either TLSException B.ByteString))
                )
                ( do
                    handshake cctx
                    sendData cctx "early" `shouldThrow` limitReached
                    bye cctx
                )
    r `shouldSatisfy` isJust
  where
    limitReached (PostHandshake (Error_Misc msg)) = "limit" `isInfixOf` msg
    limitReached _ = False

-- The client offers an unknown ticket, with a PSK of its own, before the
-- one the server issued.  Each PSK has its own binder, and the server
-- resumes with the second.
-- RFC 9846 Section 4.6.1: a client resumes only with the SNI of the session.
handshake13_psk_sni :: Bool -> CSP13 -> IO ()
handshake13_psk_sni same (CSP13 (cli, srv)) = do
    let withName name c =
            c
                { clientServerIdentification = (name, snd $ clientServerIdentification c)
                , clientUseServerNameIndication = True
                }
    sessionRefs <- twoSessionRefs
    let params =
            setPairParamsSessionManagers
                (twoSessionManagers sessionRefs)
                (withName "a.example" cli, srv)
    runTLSSimple params
    sessionParams <- readClientSessionRef sessionRefs
    expectJust "session param should be Just" sessionParams
    let name = if same then "a.example" else "b.example"
        (cli2, srv2) = setPairParamsSessionResuming (fromJust sessionParams) params
    offered <- newIORef False
    let check hs@(ClientHello ch) = do
            let psk (ExtensionRaw eid _) = eid == EID_PreSharedKey
            writeIORef offered $ any psk $ chExtensions ch
            return hs
        check hs = return hs
    withPairContextWith (id, id) (withName name cli2, srv2) $ \(cctx, sctx) -> do
        contextHookSetHandshakeRecv sctx check
        concurrently_ (handshake sctx) (handshake cctx)
    readIORef offered `shouldReturn` same

handshake13_second_psk :: IO ()
handshake13_second_psk = do
    (cli, srv) <- generate arbitraryPairParams13
    sessionRefs <- twoSessionRefs
    let params =
            setPairParamsSessionManagers (twoSessionManagers sessionRefs) $
                fixGroupsX25519 (cli, srv)
    runTLSSimple13 params FullHandshake
    Just (sid, sdata) <- readClientSessionRef sessionRefs
    let unknown =
            ( B.map (xor 0xff) sid
            , sdata{sessionSecret = B.map (xor 0xff) (sessionSecret sdata)}
            )
        (pc, ps) = params
    runTLSSimple13
        (pc{clientWantSessionResumeList = [unknown, (sid, sdata)]}, ps)
        PreSharedKey

-- RFC 9846 Section 4.1.4: a HelloRetryRequest may carry only a cookie,
-- after which the client sends the same key shares again with the cookie.
-- One with neither changes nothing and is refused with illegal_parameter.
-- The server side is played by hand.
handshake13_hrr_without_key_share :: Bool -> IO ()
handshake13_hrr_without_key_share withCookie = do
    let cipher = cipher13_AES_128_GCM_SHA256
    (clientParam, serverParam) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                ([TLS13], [TLS13])
                ([cipher], [cipher])
    let cookie = Cookie "a cookie"
    r <- timeout 10000000 $
        withPairContext (clientParam, serverParam) $ \(cctx, sctx) -> do
            let be = ctxBackend sctx
                recvRecord = do
                    hdr <- backendRecv be 5
                    let len = fromIntegral (B.index hdr 3) * 256 + fromIntegral (B.index hdr 4)
                    body <- backendRecv be len
                    return (B.head hdr, body)
                recvClientHello = do
                    (ty, body) <- recvRecord
                    if ty /= 22
                        then recvClientHello
                        else do
                            let cp = CurrentParams TLS12 Nothing
                            case decodeHandshake cp HandshakeType_ClientHello (B.drop 4 body) of
                                Right (ClientHello ch) -> return ch
                                x -> error $ show x
                sendHandshake h =
                    let bs = encodeHandshake h
                        len = B.length bs
                     in backendSend be $
                            B.pack [22, 3, 3, fromIntegral (len `div` 256), fromIntegral (len `mod` 256)]
                                <> bs
            concurrently_
                ( do
                    ch1 <- recvClientHello
                    sendHandshake $
                        ServerHello
                            SH
                                { shVersion = TLS12
                                , shRandom = hrrRandom
                                , shSession = chSession ch1
                                , shCipher = CipherId 0x1301
                                , shComp = 0
                                , shExtensions =
                                    toExtensionRaw (SupportedVersionsServerHello TLS13)
                                        : [toExtensionRaw cookie | withCookie]
                                }
                    when withCookie $ do
                        ch2 <- recvClientHello
                        findExt EID_KeyShare ch2 `shouldBe` findExt EID_KeyShare ch1
                        findExt EID_Cookie ch2 `shouldBe` Just (toExtensionRaw cookie)
                        -- handshake_failure, to end the client
                        backendSend be $ B.pack [21, 3, 3, 0, 2, 2, 40]
                )
                ( if withCookie
                    then void (E.try (handshake cctx) :: IO (Either TLSException ()))
                    else handshake cctx `shouldThrow` illegalParameter
                )
    r `shouldSatisfy` isJust
  where
    findExt i ch = find (\(ExtensionRaw eid _) -> eid == i) (chExtensions ch)
    illegalParameter (HandshakeFailed (Error_Protocol _ IllegalParameter)) = True
    illegalParameter _ = False

-- The server refuses the ClientHello the function changes, as the
-- selector expects.
-- RFC 9846 Section 4.1.2: the server changes the second ClientHello after
-- HelloRetryRequest with the function, given the first one, and refuses
-- it for the reason or accepts it.
handshake13_hrr_second_hello
    :: (ClientHello -> ClientHello -> ClientHello) -> Maybe String -> IO ()
handshake13_hrr_second_hello f mreason = do
    (cli, srv) <- generate arbitraryPairParams13
    let supported grps =
            defaultSupported
                { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
                , supportedGroups = grps
                , supportedGroupsTLS13 = [grps]
                }
        params =
            ( cli{clientSupported = (supported [X25519]){supportedGroups = [X25519, P256]}}
            , srv{serverSupported = supported [P256]}
            )
    ref <- newIORef Nothing
    let tamper (ClientHello ch) = do
            mch1 <- readIORef ref
            case mch1 of
                Nothing -> writeIORef ref (Just ch) >> pure (ClientHello ch)
                Just ch1 -> pure $ ClientHello $ f ch1 ch
        tamper h = pure h
    withPairContext params $ \(cctx, sctx) -> do
        contextHookSetHandshakeRecv sctx tamper
        case mreason of
            Nothing -> concurrently_ (handshake sctx) (handshake cctx)
            Just why ->
                concurrently_
                    (handshake sctx `shouldThrow` refusedFor IllegalParameter why)
                    (handshake cctx `shouldThrow` anyTLSException)
    readIORef ref >>= (`shouldSatisfy` isJust)

otherRandom
    , extensionAdded
    , firstKeyShare
    , reordered
        :: ClientHello -> ClientHello -> ClientHello
otherRandom _ ch = ch{chRandom = ClientRandom $ B.replicate 32 0}
extensionAdded _ ch =
    ch{chExtensions = ExtensionRaw (ExtensionID 0xfafa) "" : chExtensions ch}
firstKeyShare ch1 ch = ch{chExtensions = map replace $ chExtensions ch}
  where
    replace (ExtensionRaw EID_KeyShare _) =
        fromJust $ find (\(ExtensionRaw eid _) -> eid == EID_KeyShare) $ chExtensions ch1
    replace e = e
reordered _ ch = ch{chExtensions = reverse $ chExtensions ch}

serverRefusesHello
    :: (ClientParams, ServerParams)
    -> (ClientHello -> ClientHello)
    -> Selector TLSException
    -> IO ()
serverRefusesHello params f refused =
    withPairContext params $ \(cctx, sctx) -> do
        contextHookSetHandshakeRecv sctx tamper
        concurrently_
            (handshake sctx `shouldThrow` refused)
            (handshake cctx `shouldThrow` anyTLSException)
  where
    tamper (ClientHello ch) = pure $ ClientHello $ f ch
    tamper h = pure h

-- The client refuses the ServerHello the function changes, as the
-- selector expects.
clientRefusesHello
    :: (ClientParams, ServerParams)
    -> (ServerHello -> ServerHello)
    -> Selector TLSException
    -> IO ()
clientRefusesHello params f refused =
    withPairContext params $ \(cctx, sctx) -> do
        contextHookSetHandshakeRecv cctx tamper
        concurrently_
            (handshake sctx `shouldThrow` anyTLSException)
            (handshake cctx `shouldThrow` refused)
  where
    tamper (ServerHello sh) = pure $ ServerHello $ f sh
    tamper h = pure h

withoutExt :: ExtensionID -> ClientHello -> ClientHello
withoutExt i ch =
    ch{chExtensions = filter (\(ExtensionRaw eid _) -> eid /= i) $ chExtensions ch}

refusedWith :: AlertDescription -> TLSException -> Bool
refusedWith ad = refusedFor ad ""

-- Refused with the alert, for a reason containing the string.
refusedFor :: AlertDescription -> String -> TLSException -> Bool
refusedFor ad needle (HandshakeFailed (Error_Protocol msg ad')) =
    ad == ad' && needle `isInfixOf` msg
refusedFor _ _ _ = False

unhexBytes :: String -> B.ByteString
unhexBytes [] = B.empty
unhexBytes (a : b : rest) = B.cons (read ['0', 'x', a, b]) (unhexBytes rest)
unhexBytes _ = error "unhexBytes"

-- A Finished message with a zero verify_data of SHA-256 size.
trailingFinished :: B.ByteString
trailingFinished = B.pack (20 : 0 : 0 : 32 : replicate 32 0)

-- Groups fixed so that no HelloRetryRequest happens.
fixGroupsX25519 :: (ClientParams, ServerParams) -> (ClientParams, ServerParams)
fixGroupsX25519 (cli, srv) =
    ( cli{clientSupported = (clientSupported cli){supportedGroups = [X25519]}}
    , srv
        { serverSupported =
            (serverSupported srv)
                { supportedGroups = [X25519]
                , supportedGroupsTLS13 = [[X25519]]
                }
        }
    )

-- RFC 9846 Section 5.1: handshake records are never empty.  The client's
-- ClientHello record gets an empty one before it or in the middle of it.
handshake_empty_handshake_record :: Bool -> IO ()
handshake_empty_handshake_record first = do
    (clientParam, serverParam) <- generate arbitrary
    ref <- newIORef False
    let split body
            | first = ["", body]
            | otherwise = [B.take 10 body, "", B.drop 10 body]
    r <- timeout 10000000 $
        withPairContextWith (splitFirstRecord ref split, id) (clientParam, serverParam) $
            \(cctx, sctx) ->
                concurrently_
                    (handshake sctx `shouldThrow` refusedFor UnexpectedMessage "empty")
                    (handshake cctx `shouldThrow` anyTLSException)
    r `shouldSatisfy` isJust
    readIORef ref `shouldReturn` True

-- RFC 9846 Section 5.1 lets a handshake message be split into records of
-- any non-zero size.  The ClientHello is sent a byte a record, which the
-- default limit of 2048 records accepts and the given limit refuses.
handshake_one_byte_records :: Version -> Maybe Int -> IO ()
handshake_one_byte_records ver mlim = do
    (clientParam, serverParam) <-
        fixGroupsX25519
            <$> generate
                (arbitraryPairParamsWithVersionsAndCiphers ([ver], [ver]) (ciphers, ciphers))
    let serverParam' = case mlim of
            Nothing -> serverParam
            Just lim ->
                let shared = serverShared serverParam
                 in serverParam
                        { serverShared =
                            shared{sharedLimit = (sharedLimit shared){limitHandshakeFragment = lim}}
                        }
    ref <- newIORef False
    let split = map B.singleton . B.unpack
    r <- timeout 10000000 $
        withPairContextWith (splitFirstRecord ref split, id) (clientParam, serverParam') $
            \(cctx, sctx) -> case mlim of
                Nothing -> concurrently_ (handshake sctx) (handshake cctx)
                Just _ ->
                    concurrently_
                        (handshake sctx `shouldThrow` refusedFor UnexpectedMessage "too many")
                        (handshake cctx `shouldThrow` anyTLSException)
    r `shouldSatisfy` isJust
    readIORef ref `shouldReturn` True
  where
    ciphers
        | ver == TLS13 = [cipher13_AES_128_GCM_SHA256]
        | otherwise = [cipher_ECDHE_RSA_WITH_AES_128_GCM_SHA256]

-- Sends the body of the first record, which is expected to be a plaintext
-- handshake record, in the records the function splits it into.
splitFirstRecord
    :: IORef Bool -> (B.ByteString -> [B.ByteString]) -> Backend -> Backend
splitFirstRecord ref split be =
    be
        { backendSend = \bs -> do
            done <- readIORef ref
            if done || B.take 1 bs /= B.singleton 22
                then backendSend be bs
                else do
                    writeIORef ref True
                    let len = fromIntegral (B.index bs 3) * 256 + fromIntegral (B.index bs 4)
                        (body, rest) = B.splitAt len $ B.drop 5 bs
                        record b = B.take 3 bs <> encodeWord16 (fromIntegral $ B.length b) <> b
                    backendSend be $ B.concat (map record (split body)) <> rest
        }

-- Puts bytes made from its body at the end of the first record sent, which
-- is expected to be a plaintext handshake record.
appendToFirstRecord
    :: IORef Bool -> (B.ByteString -> B.ByteString) -> Backend -> Backend
appendToFirstRecord ref mkExtra be =
    be
        { backendSend = \bs -> do
            done <- readIORef ref
            if done || B.take 1 bs /= B.singleton 22
                then backendSend be bs
                else do
                    writeIORef ref True
                    let len = fromIntegral (B.index bs 3) * 256 + fromIntegral (B.index bs 4)
                        (body, rest) = B.splitAt len $ B.drop 5 bs
                        extra = mkExtra body
                        len' = len + B.length extra
                        hdr =
                            B.take 3 bs
                                <> B.pack [fromIntegral (len' `div` 256), fromIntegral (len' `mod` 256)]
                    backendSend be $ hdr <> body <> extra <> rest
        }

-- A ChangeCipherSpec is the single byte 1; any other value is answered with
-- unexpected_message (RFC 8446 Section 5), and so is one carrying two of
-- them.  The client's ChangeCipherSpec record is made two bytes long.  The
-- groups are fixed so that a TLS 1.3 handshake goes through a
-- HelloRetryRequest -- after which the client sends its ChangeCipherSpec
-- before the second ClientHello -- or not, as the test asks.
malformed_ccs_unexpected :: Version -> Cipher -> [Group] -> [Group] -> IO ()
malformed_ccs_unexpected version cipher cgroups sgroups = do
    (clientParam0, serverParam0) <-
        generate $
            arbitraryPairParamsWithVersionsAndCiphers
                ([version], [version])
                ([cipher], [cipher])
    let clientParam =
            clientParam0
                { clientSupported = (clientSupported clientParam0){supportedGroups = cgroups}
                }
        serverParam =
            serverParam0
                { serverSupported =
                    (serverSupported serverParam0)
                        { supportedGroups = sgroups
                        , supportedGroupsTLS13 = [sgroups]
                        }
                }
    seen <- newIORef False
    let ccs = B.pack [20, 3, 3, 0, 1, 1]
        doubled = B.pack [20, 3, 3, 0, 2, 1, 1]
        double be =
            be
                { backendSend = \bs ->
                    if ccs `B.isPrefixOf` bs
                        then do
                            writeIORef seen True
                            backendSend be $ doubled <> B.drop 6 bs
                        else backendSend be bs
                }
    -- a TLS 1.3 server takes the client's ChangeCipherSpec and Finished in
    -- its first recvData, a TLS 1.2 one in handshake
    r <- timeout 10000000 $
        withPairContextWith (double, id) (clientParam, serverParam) $ \(cctx, sctx) ->
            concurrently_
                ((handshake sctx >> recvData sctx) `shouldThrow` rejectedAsUnexpected)
                ( void
                    (E.try (handshake cctx >> recvData cctx) :: IO (Either TLSException B.ByteString))
                )
    r `shouldSatisfy` isJust
    readIORef seen `shouldReturn` True

rejectedAsUnexpected :: TLSException -> Bool
rejectedAsUnexpected (HandshakeFailed (Error_Packet_unexpected _ _)) = True
rejectedAsUnexpected (Terminated _ _ (Error_Packet_unexpected _ _)) = True
rejectedAsUnexpected _ = False

-- An AES-128-GCM TLS 1.3 record: content and inner type, protected with the
-- record header as additional data and the sequence number in the nonce.
protect13 :: B.ByteString -> B.ByteString -> Word64 -> Word8 -> B.ByteString -> B.ByteString
protect13 key iv sqn innerType content = hdr <> ct <> BA.convert tag
  where
    len = B.length content + 1 + 16
    hdr = B.pack [23, 3, 3, fromIntegral (len `div` 256), fromIntegral (len `mod` 256)]
    sqnBytes = B.pack [fromIntegral (sqn `shiftR` (8 * i)) | i <- [7, 6 .. 0]]
    nonce = B.pack $ B.zipWith xor iv (B.replicate 4 0 <> sqnBytes)
    aes = throwCryptoError (cipherInit key) :: AES128
    aead = throwCryptoError (aeadInit AEAD_GCM aes nonce)
    (AuthTag tag, ct) = aeadSimpleEncrypt aead hdr (content <> B.singleton innerType) 16

peerSentUnexpected :: TLSException -> Bool
peerSentUnexpected (Terminated True _ (Error_Protocol _ UnexpectedMessage)) = True
peerSentUnexpected _ = False

serverRejectedUnexpectedFirst :: TLSException -> Bool
serverRejectedUnexpectedFirst (HandshakeFailed (Error_Packet_unexpected _ _)) = True
serverRejectedUnexpectedFirst _ = False

expectJust :: String -> Maybe a -> Expectation
expectJust tag mx = case mx of
    Nothing -> expectationFailure tag
    Just _ -> return ()
