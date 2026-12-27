{-# LANGUAGE Strict #-}

module Network.TLS.Parameters (
    ClientParams (..),
    defaultParamsClient,
    ServerParams (..),
    defaultParamsServer,
    CommonParams,
    DebugParams (..),
    defaultDebugParams,
    defaultKeyLogger,
    ClientHooks (..),
    defaultClientHooks,
    OnCertificateRequest,
    OnServerCertificate,
    ServerHooks (..),
    defaultServerHooks,
    Supported (..),
    defaultSupported,
    Shared (..),
    defaultShared,
    Limit (..),
    defaultLimit,

    -- * Parameters
    MaxFragmentEnum (..),
    EMSMode (..),
    GroupUsage (..),
    CertificateUsage (..),
    CertificateRejectReason (..),
    Information (..),
) where

import Control.Concurrent (MVar, newMVar, withMVar)
import Crypto.HPKE
import Data.Default (Default (def))
import Data.X509 (ExtKeyUsagePurpose (..))
import System.Environment (lookupEnv)
import System.IO.Unsafe (unsafePerformIO)

import Network.TLS.Cipher
import Network.TLS.Compression
import Network.TLS.Credentials
import Network.TLS.Crypto
import Network.TLS.ECH.Config
import Network.TLS.Extension
import Network.TLS.Extra.Cipher
import Network.TLS.Handshake.State
import Network.TLS.Imports
import Network.TLS.Measurement
import Network.TLS.RNG (Seed)
import Network.TLS.Session
import Network.TLS.Struct
import qualified Network.TLS.Struct as Struct
import Network.TLS.Types (HostName)
import Network.TLS.X509

type CommonParams = (Supported, Shared, DebugParams)

-- | All settings should not be used in production
data DebugParams = DebugParams
    { debugSeed :: Maybe Seed
    -- ^ Disable the true randomness in favor of a deterministic seed,
    -- from which deterministic random values are produced.  This is
    -- useful for tests and debugging.  Do not use in production.
    --
    -- Default: 'Nothing'
    , debugPrintSeed :: Seed -> IO ()
    -- ^ Add a way to print the seed that was randomly generated.  Reusing
    -- the same seed with 'debugSeed' will reproduce the same randomness.
    --
    -- Default: no printing
    , debugVersionForced :: Maybe Version
    -- ^ Force to choose this version in the server side.
    --
    -- Default: 'Nothing'
    , debugKeyLogger :: String -> IO ()
    -- ^ Printing main keys.
    --
    -- Default: no printing
    , debugError :: String -> IO ()
    -- ^ Printing errors which terminate the connection.  A rejected
    -- certificate chain is printed in PEM.
    --
    -- Default: no printing
    , debugTraceKey :: String -> IO ()
    -- ^ Printing transcript hashes for tracing the key schedule.
    --
    -- Default: no printing
    }

{-# NOINLINE keyLogLock #-}
keyLogLock :: MVar ()
keyLogLock = unsafePerformIO $ newMVar ()

{-# NOINLINE keyLogFile #-}
keyLogFile :: Maybe FilePath
keyLogFile = unsafePerformIO $ lookupEnv "SSLKEYLOGFILE"

-- | Key logger with the SSLKEYLOGFILE environment variable.
defaultKeyLogger :: String -> IO ()
defaultKeyLogger ~msg = case keyLogFile of
    Nothing -> return ()
    Just file -> withMVar keyLogLock $ \_ -> appendFile file (msg ++ "\n")

-- | Default value for 'DebugParams'
defaultDebugParams :: DebugParams
defaultDebugParams =
    DebugParams
        { debugSeed = Nothing
        , debugPrintSeed = const (return ())
        , debugVersionForced = Nothing
        , debugKeyLogger = defaultKeyLogger
        , debugError = \ ~_ -> return ()
        , debugTraceKey = \ ~_ -> return ()
        }

instance Show DebugParams where
    show _ = "DebugParams"
instance Default DebugParams where
    def = defaultDebugParams

{-# DEPRECATED clientUseMaxFragmentLength "UseMaxFragmentLength is deprecated" #-}

data ClientParams = ClientParams
    { clientUseMaxFragmentLength :: Maybe MaxFragmentEnum
    -- ^ Not used any more.  Use 'limitRecordSize' instead.
    --
    -- Default: 'Nothing'
    , clientServerIdentification :: (HostName, ByteString)
    -- ^ Define the name of the server, along with an extra service
    -- identification blob.  It is important that the hostname part
    -- is properly filled for security reasons, as it allows to properly
    -- associate the remote side with the given certificate during a
    -- handshake.
    --
    -- An internationalized domain name must be given in its IDNA A-label
    -- (Punycode) form, e.g. @\"xn--mnchen-3ya.de\"@, not @\"münchen.de\"@.
    -- With 'clientUseServerNameIndication', a non-ASCII host name makes
    -- the handshake fail (RFC 6066 Section 3).
    --
    -- The extra blob is useful to differentiate services running on
    -- the same host, but that might have different certificates
    -- given. It's only used as part of the X509 validation
    -- infrastructure.
    --
    -- This value is typically set by 'defaultParamsClient'.
    , clientUseServerNameIndication :: Bool
    -- ^ Allow the use of the Server Name Indication TLS extension
    -- during handshake, which allows the client to specify which host
    -- name it's trying to access. This is useful to distinguish
    -- CNAME aliasing (e.g. web virtual host).
    --
    -- Default: 'True'
    , clientWantSessionResume :: Maybe (SessionID, SessionData)
    -- ^ Try to establish a connection using this session for TLS
    -- 1.2/TLS 1.3.  This can be used for TLS 1.3 but for backward
    -- compatibility purpose only.  Use 'clientWantSessionResumeList'
    -- instead for TLS 1.3.
    --
    -- Default: 'Nothing'
    , clientWantSessionResumeList :: [(SessionID, SessionData)]
    -- ^ Try to establish a connection using one of these sessions
    -- especially for TLS 1.3.  This takes precedence over
    -- 'clientWantSessionResume'.  For convenience, this can be
    -- specified for TLS 1.2 but only the first entry is used.
    --
    -- Default: @[]@
    , clientWantTicket :: Bool
    -- ^ Whether to solicit TLS 1.2 session tickets (or TLS 1.3
    -- resumption PSKs) from servers.  With a 'False' setting,
    -- stateless clients that never do resumption can avoid
    -- wasting server and client resources used to generate,
    -- transmit and process tickets that will never be used.
    --
    -- Default: 'True'
    --
    -- @since 2.4.1
    , clientShared :: Shared
    -- ^ See the default value of 'Shared'.
    , clientHooks :: ClientHooks
    -- ^ See the default value of 'ClientHooks'.
    , clientSupported :: Supported
    -- ^ See the default value of 'Supported'.
    , clientDebug :: DebugParams
    -- ^ See the default value of 'DebugParams'.
    , clientUseEarlyData :: Bool
    -- ^ Client tries to send early data in TLS 1.3 via 'Network.TLS.sendData' if
    -- possible.  If not accepted by the server, see 'clientResendEarlyData'.
    --
    -- Default: 'False'
    , clientResendEarlyData :: Bool
    -- ^ If 'True', early data rejected by the server is re-sent
    -- automatically after the Finished, but only if the negotiated ALPN
    -- protocol is the one of the session; otherwise the handshake fails
    -- (RFC 9846 Section 4.3.10).  If 'False', it is never re-sent, and
    -- 'Network.TLS.sendData' drops data until the application allows it
    -- again: see 'Network.TLS.earlyDataRejectedSTM'.
    --
    -- Default: 'True'
    --
    -- @since 2.7.1
    , clientUseECH :: Bool
    -- ^ Enabling Encrypted Client Hello.
    -- If 'sharedECHConfigList' is null, a greasing ECH extension is sent
    -- and the handshake goes on as usual.
    -- Otherwise, a valid ECH is sent.
    -- If the server rejects ECH in Server Hello,
    -- the client sends an alert after negotiation.
    --
    -- Default: 'False'
    --
    -- @since 2.1.9
    }
    deriving (Show)

-- | Default value for 'ClientParams'
defaultParamsClient :: HostName -> ByteString -> ClientParams
defaultParamsClient serverName serverId =
    ClientParams
        { clientUseMaxFragmentLength = Nothing
        , clientServerIdentification = (serverName, serverId)
        , clientUseServerNameIndication = True
        , clientWantSessionResume = Nothing
        , clientWantSessionResumeList = []
        , clientWantTicket = True
        , clientShared = def
        , clientHooks = def
        , clientSupported = def
        , clientDebug = defaultDebugParams
        , clientUseEarlyData = False
        , clientResendEarlyData = True
        , clientUseECH = False
        }

data ServerParams = ServerParams
    { serverWantClientCert :: Bool
    -- ^ Request a certificate from client.
    --
    -- Default: 'False'
    , serverCACertificates :: [SignedCertificate]
    -- ^ This is a list of certificates from which the distinguished
    -- names are sent in certificate request messages.
    --
    -- Default: @[]@
    , serverDHEParams :: Maybe DHParams
    -- ^ Server optional Diffie-Hellman parameters.  Setting
    -- parameters is necessary for FFDHE key exchange when clients are
    -- not compatible with RFC 7919.
    --
    -- Value can be one of the standardized groups from module
    -- "Network.TLS.Extra.FFDHE" or custom parameters generated with
    -- 'Crypto.PubKey.DH.generateParams'.
    --
    -- Default: 'Nothing'
    , serverHooks :: ServerHooks
    -- ^ See the default value of 'ServerHooks'.
    , serverShared :: Shared
    -- ^ See the default value of 'Shared'.
    , serverSupported :: Supported
    -- ^ See the default value of 'Supported'.
    , serverDebug :: DebugParams
    -- ^ See the default value of 'DebugParams'.
    , serverEarlyDataSize :: Word32
    -- ^ Server accepts this size of early data in TLS 1.3.  0 means
    -- that the server does not accept early data.
    --
    -- Early data can be replayed.  The server is to accept 0-RTT for the
    -- same handshake at most once (RFC 9846 Section 8), which is left to
    -- 'sessionResumeOnlyOnce' of the session manager.  Both managers of
    -- tls-session-manager do so, the session ticket one since 0.1.3 and
    -- only within a process.
    --
    -- Rejected early data is skipped only up to this size (RFC 9846
    -- Section 4.3.10).  Lowering it while tickets with a larger size are
    -- out makes the server close the connections of clients sending more.
    --
    -- Default: 0
    , serverTicketLifetime :: Int
    -- ^ Lifetime in seconds for session tickets generated by the
    -- server.  Acceptable value range is 0 to 604800 (7 days).
    --
    -- Default: 7200 (2 hours)
    , serverECHKey :: [(ConfigId, ByteString)]
    -- ^ ECH secret keys.
    --
    -- Default: @[]@
    --
    -- @since 2.1.9
    }
    deriving (Show)

defaultParamsServer :: ServerParams
defaultParamsServer =
    ServerParams
        { serverWantClientCert = False
        , serverCACertificates = []
        , serverDHEParams = Nothing
        , serverHooks = def
        , serverShared = def
        , serverSupported = def
        , serverDebug = defaultDebugParams
        , serverEarlyDataSize = 0
        , serverTicketLifetime = 7200
        , serverECHKey = []
        }

instance Default ServerParams where
    def = defaultParamsServer

-- | List all the supported algorithms, versions, ciphers, etc supported.
data Supported = Supported
    { supportedVersions :: [Version]
    -- ^ Supported versions by this context.  On the client side, the
    -- highest version will be used to establish the connection.  On
    -- the server side, the highest version that is less or equal than
    -- the client version will be chosen.
    --
    -- Versions should be listed in preferred order, i.e. higher
    -- versions first.
    --
    -- Default: @[TLS13,TLS12]@
    , supportedCiphers :: [Cipher]
    -- ^ Supported cipher methods.
    --
    -- Default: 'Network.TLS.Extra.Cipher.ciphersuite_default'
    , supportedMinRSAKeySize :: Int
    -- ^ The least size in bits of the RSA key in the peer's leaf
    -- certificate.  A shorter one is refused with bad_certificate; 0 lets
    -- any size through.
    --
    -- Default: 2048
    , supportedMaxRSAKeySize :: Int
    -- ^ The largest size in bits of the RSA key in the peer's leaf
    -- certificate.  Verifying with a larger key costs more CPU, which the
    -- peer chooses.  A longer one is refused with bad_certificate; 0 lets
    -- any size through.
    --
    -- Default: 8192
    , supportedClientCertificatePurposes :: [ExtKeyUsagePurpose]
    -- ^ Server only.  A client's leaf certificate with Extended Key Usage
    -- is refused with bad_certificate unless it allows one of these.
    -- Adding 'KeyUsagePurpose_ServerAuth' accepts a server certificate.
    --
    -- Default: @[KeyUsagePurpose_ClientAuth]@
    --
    -- @since 2.5.0
    , supportedMinDHKeySize :: Int
    -- ^ The least size in bits of the prime of the DH parameters a TLS 1.2
    -- server sends.  A smaller one is refused with insufficient_security
    -- before 'onCustomFFDHEGroup' is called; 0 lets any size through.
    --
    -- Default: 2048, the size of the smallest group of RFC 7919
    , supportedMaxDHKeySize :: Int
    -- ^ The largest size in bits of the prime of the DH parameters a TLS
    -- 1.2 server sends.  Computing with a larger prime costs more CPU,
    -- which the server chooses.  A larger one is refused with
    -- handshake_failure before 'onCustomFFDHEGroup' is called; 0 lets any
    -- size through.
    --
    -- Default: 8192, the size of the largest group of RFC 7919
    , supportedClientCipherOrder :: Bool
    -- ^ Whether a server chooses among the ciphers in common in the
    -- client's order of preference, rather than in the order of
    -- 'supportedCiphers'.  A client without AES acceleration can then get
    -- ChaCha20-Poly1305 from a server that has it.
    --
    -- Default: 'False'
    , supportedCompressions :: [Compression]
    -- ^ Supported compressions methods.  By default only the "null"
    -- compression is supported, which means no compression will be
    -- performed.  Allowing other compression method is not advised as
    -- it causes a connection failure when TLS 1.3 is negotiated.
    --
    -- Default: @[nullCompression]@
    , supportedHashSignatures :: [SignatureScheme]
    -- ^ All supported signature schemes for client
    -- certificate verification and server signature in (EC)DHE,
    -- ordered by decreasing priority.
    --
    -- This list is sent to the peer as part of the
    -- "signature_algorithms" extension.  It is used to restrict
    -- accepted signatures received from the peer at TLS level (not in
    -- X.509 certificates).
    --
    -- The list also impacts the selection of possible algorithms when
    -- generating signatures.
    --
    -- Note: with TLS 1.3 some algorithms have been deprecated and
    -- will not be used even when listed in the parameter: MD5, SHA-1,
    -- SHA-224, RSA PKCS#1, DSA.
    --
    -- Default: 'supportedSignatureSchemes'
    , supportedSecureRenegotiation :: Bool
    -- ^ Secure renegotiation defined in RFC5746.  If 'True', clients
    --   send the renegotiation_info extension.  If 'True', servers
    --   handle the extension or the renegotiation SCSV then send the
    --   renegotiation_info extension.
    --
    --   Default: 'True'
    , supportedClientInitiatedRenegotiation :: Bool
    -- ^ If 'True', renegotiation is allowed from the client side.
    --   This is vulnerable to DOS attacks.  If 'False', renegotiation
    --   is allowed only from the server side via HelloRequest.
    --
    --   Default: 'False'
    , supportedExtendedMainSecret :: EMSMode
    -- ^ The mode regarding extended main secret.  Enabling this
    -- extension provides better security for TLS 1.2.  TLS
    -- 1.3 provides the security properties natively and does not need
    -- the extension.
    --
    -- By default the extension is 'RequireEMS'.  So, the handshake
    -- will fail when the peer does not support the extension.
    --
    -- Default: 'RequireEMS'
    , supportedSession :: Bool
    -- ^ Set if we support session.
    --
    --   Default: 'True'
    , supportedFallbackScsv :: Bool
    -- ^ Support for fallback SCSV defined in RFC7507.  If 'True',
    --   servers reject handshakes which suggest a lower protocol than
    --   the highest protocol supported.
    --
    --   Default: 'True'
    , supportedEmptyPacket :: Bool
    -- ^ A workaround for CBC in TLS 1.0.  Not used any more since TLS
    -- 1.0 is not supported.
    --
    --   Default: 'True'
    , supportedHPKE :: [(KEM_ID, KDF_ID, AEAD_ID)]
    -- ^ Client only.  HPKE cipher suites for ECH in preferred order.
    --
    -- Default: X25519 and P-256 with AES-128-GCM or ChaCha20-Poly1305,
    -- and P-521 with AES-256-GCM
    --
    -- @since 2.1.9
    , supportedGroups :: [Group]
    -- ^ A list of supported elliptic curves and finite-field groups
    --   in preferred order.
    --
    --   * TLS 1.3 client: this list is used as the 1st argument to
    --     'onSelectKeyShareGroups' to select groups in "key_share".
    --     This list is also used as values of "supported_groups".
    --   * TLS 1.3 server: this list is not used.
    --   * TLS 1.2 client: this list is also used as values of
    --     "supported_groups".
    --   * TLS 1.2 server: this list is used to select a key exchange
    --     mechanism.
    --
    --   The list is sent to the server as part of the
    --   "supported_groups" extension.  It is used in both clients and
    --   servers to restrict accepted groups in DH key exchange.  Up
    --   until TLS v1.2, it is also used by a client to restrict
    --   accepted elliptic curves in ECDSA signatures.
    --
    --   The default value includes all groups with security strength
    --   of 128 bits or more.
    --
    --   Default: @[X25519MLKEM768,P256MLKEM768,P384MLKEM1024,X25519,P256,P384,X448,P521,FFDHE3072,FFDHE4096,FFDHE6144,FFDHE8192,MLKEM768,MLKEM1024]@
    , supportedGroupsTLS13 :: [[Group]]
    -- ^ The inside @[Group]@ is the list of @Group@ at the same level
    -- in preferred order.  The inside @[Group]@s are also listed in
    -- preferred order.
    --
    -- TLS 1.3 server: this is used as the 1st argument to
    -- 'onSelectKeyShare'.
    --
    -- Default: @[[X25519MLKEM768,P256MLKEM768,P384MLKEM1024],[X25519,P256],[P384,X448,P521],[FFDHE2048,FFDHE3072,FFDHE4096,FFDHE6144,FFDHE8192],[MLKEM768,MLKEM1024]]@
    --
    -- @since 2.2.3
    }
    deriving (Show, Eq)

-- | Client or server policy regarding Extended Main Secret
data EMSMode
    = -- | Extended Main Secret is not used
      NoEMS
    | -- | Extended Main Secret is allowed
      AllowEMS
    | -- | Extended Main Secret is required
      RequireEMS
    deriving (Show, Eq)

defaultHPKE :: [(KEM_ID, KDF_ID, AEAD_ID)]
defaultHPKE =
    [ (DHKEM_X25519_HKDF_SHA256, HKDF_SHA256, AES_128_GCM)
    , (DHKEM_X25519_HKDF_SHA256, HKDF_SHA256, ChaCha20Poly1305)
    , (DHKEM_P256_HKDF_SHA256, HKDF_SHA256, AES_128_GCM)
    , (DHKEM_P256_HKDF_SHA256, HKDF_SHA512, AES_128_GCM)
    , (DHKEM_P256_HKDF_SHA256, HKDF_SHA256, ChaCha20Poly1305)
    , (DHKEM_P521_HKDF_SHA512, HKDF_SHA512, AES_256_GCM)
    ]

defaultSupported :: Supported
defaultSupported =
    Supported
        { supportedVersions = [TLS13, TLS12]
        , supportedCiphers = ciphersuite_default
        , supportedMinRSAKeySize = 2048
        , supportedMaxRSAKeySize = 8192
        , supportedClientCertificatePurposes = [KeyUsagePurpose_ClientAuth]
        , supportedMinDHKeySize = 2048
        , supportedMaxDHKeySize = 8192
        , supportedClientCipherOrder = False
        , supportedCompressions = [nullCompression]
        , supportedHashSignatures = Struct.supportedSignatureSchemes
        , supportedSecureRenegotiation = True
        , supportedClientInitiatedRenegotiation = False
        , supportedExtendedMainSecret = RequireEMS
        , supportedSession = True
        , supportedFallbackScsv = True
        , supportedEmptyPacket = True
        , supportedHPKE = defaultHPKE
        , supportedGroups = supportedNamedGroups
        , supportedGroupsTLS13 = supportedNamedGroupsTLS13
        }

instance Default Supported where
    def = defaultSupported

-- | Parameters that are common to clients and servers.
data Shared = Shared
    { sharedCredentials :: Credentials
    -- ^ The list of certificates and private keys that a server will
    -- use as part of authentication to clients.  Actual credentials
    -- that are used are selected dynamically from this list based on
    -- client capabilities.  Additional credentials returned by
    -- 'onServerNameIndication' are also considered.
    --
    -- When credential list is left empty (the default value), no key
    -- exchange can take place.
    --
    -- Default: 'mempty'
    , sharedSessionManager :: SessionManager
    -- ^ Callbacks used by clients and servers in order to resume TLS
    -- sessions.  The default implementation never resumes sessions.
    -- Package
    -- <https://hackage.haskell.org/package/tls-session-manager
    -- tls-session-manager> provides an in-memory implementation.
    --
    -- Default: 'noSessionManager'
    , sharedCAStore :: CertificateStore
    -- ^ A collection of trust anchors to be used by a client as part
    -- of validation of server certificates.  This is set as first
    -- argument to function 'onServerCertificate'.  Package
    -- <https://hackage.haskell.org/package/crypton-x509-system
    -- crypton-x509-system> gives access to a default certificate
    -- store configured in the system.
    --
    -- Default: 'mempty'
    , sharedValidationCache :: ValidationCache
    -- ^ Callbacks that may be used by a client to cache certificate
    -- validation results (positive or negative) and avoid expensive
    -- signature check.  The default implementation does not have any
    -- caching.
    --
    -- See the default value of 'ValidationCache'.
    , sharedHelloExtensions :: [ExtensionRaw]
    -- ^ Additional extensions to be sent during the Hello sequence.
    --
    -- For a client this is always included in message ClientHello.
    -- For a server, this is sent in messages ServerHello or
    -- EncryptedExtensions based on the TLS version.
    --
    -- Default: @[]@
    , sharedECHConfigList :: ECHConfigList
    -- ^ ECH configuration.
    --
    -- Default: @[]@
    --
    -- @since 2.1.9
    , sharedLimit :: Limit
    -- ^ Limitation parameters.
    --
    -- See the default value of 'Limit'.
    --
    -- @since 2.1.8
    }

instance Show Shared where
    show _ = "Shared"
instance Default Shared where
    def = defaultShared

defaultShared :: Shared
defaultShared =
    Shared
        { sharedCredentials = mempty
        , sharedSessionManager = noSessionManager
        , sharedCAStore = mempty
        , sharedValidationCache = def
        , sharedHelloExtensions = []
        , sharedECHConfigList = []
        , sharedLimit = defaultLimit
        }

-- | Group usage callback possible return values.
data GroupUsage
    = -- | usage of group accepted
      GroupUsageValid
    | -- | usage of group provides insufficient security
      GroupUsageInsecure
    | -- | usage of group rejected for other reason (specified as string)
      GroupUsageUnsupported String
    | -- | usage of group with an invalid public value
      GroupUsageInvalidPublic
    deriving (Show, Eq)

defaultGroupUsage :: Int -> DHParams -> DHPublic -> IO GroupUsage
defaultGroupUsage minBits params public
    | even $ dhParamsGetP params =
        return $ GroupUsageUnsupported "invalid odd prime"
    | not $ dhValid params (dhParamsGetG params) =
        return $ GroupUsageUnsupported "invalid generator"
    | not $ dhValid params (dhUnwrapPublic public) =
        return GroupUsageInvalidPublic
    -- To prevent Logjam attack
    | dhParamsGetBits params < minBits = return GroupUsageInsecure
    | otherwise = return GroupUsageValid

-- | Type for 'onCertificateRequest'. This type synonym is to make
--   document readable.
type OnCertificateRequest =
    ( [CertificateType]
    , Maybe [SignatureScheme]
    , [DistinguishedName]
    )
    -> IO (Maybe (CertificateChain, PrivKey))

-- | Type for 'onServerCertificate'. This type synonym is to make
--   document readable.
type OnServerCertificate =
    CertificateStore
    -> ValidationCache
    -> ServiceID
    -> CertificateChain
    -> IO [FailedReason]

-- | A set of callbacks run by the clients for various corners of TLS establishment
data ClientHooks = ClientHooks
    { onCertificateRequest :: OnCertificateRequest
    -- ^ This action is called when a certificate request is
    -- received from the server. The callback argument is the
    -- information from the request.  The server, at its discretion,
    -- may be willing to continue the handshake without a client
    -- certificate.  Therefore, the callback is free to return
    -- 'Nothing' to indicate that no client certificate should be
    -- sent, despite the server's request.  In some cases it may be
    -- appropriate to get user consent before sending the certificate;
    -- the content of the user's certificate may be sensitive and
    -- intended only for specific servers.
    --
    -- The action should select a certificate chain of one of the
    -- given certificate types and one of the certificates in the
    -- chain should (if possible) be signed by one of the given
    -- distinguished names.  Some servers, that don't have a narrow
    -- set of preferred issuer CAs, will send an empty
    -- 'DistinguishedName' list, rather than send all the names from
    -- their trusted CA bundle.  If the client does not have a
    -- certificate chaining to a matching CA, it may choose a default
    -- certificate instead.
    --
    -- Each certificate except the last should be signed by the
    -- following one.  The returned private key must be for the first
    -- certificate in the chain.  This key will be used for signing
    -- the certificate verify message.
    --
    -- The public key in the first certificate, and the matching
    -- returned private key must be compatible with one of the list of
    -- 'SignatureScheme' value when provided.  TLS 1.3
    -- changes the meaning of the list elements, adding explicit code
    -- points for each supported pair of hash and signature (public
    -- key) algorithms, rather than combining separate codes for the
    -- hash and key.  For details see
    -- <https://tools.ietf.org/html/rfc8446#section-4.2.3 RFC 8446>
    -- section 4.2.3.  When no compatible certificate chain is
    -- available, return 'Nothing' if it is OK to continue without a
    -- client certificate.  Returning a non-matching certificate
    -- should result in a handshake failure.
    --
    -- While the TLS version is not provided to the callback, the
    -- content of the @signature_algorithms@ list provides a strong
    -- hint, since TLS 1.3 servers will generally list the RSASSA-PSS
    -- schemes, whose first octet is @0x08@.
    --
    -- Note that it is the responsibility of this action to select a
    -- certificate matching one of the requested certificate types
    -- (public key algorithms).  Returning a non-matching one will
    -- lead to handshake failure later.
    --
    -- 'sharedCredentials' is for servers: a client sends the certificate
    -- this action returns, for example one loaded from files.  The CA of
    -- the server belongs in 'sharedCAStore'.
    --
    -- > cred <- either error id <$> credentialLoadX509 "client.crt" "client.key"
    -- > let hooks = defaultClientHooks{onCertificateRequest = \_ -> return (Just cred)}
    --
    -- Default: returns 'Nothing' anyway.
    , onServerCertificate :: OnServerCertificate
    -- ^ Used by the client to validate the server certificate.  The
    -- default implementation calls 'validateDefault' which validates
    -- according to the default hooks and checks provided by
    -- "Data.X509.Validation".  This can be replaced with a custom
    -- validation function using different settings.
    --
    -- The function is not expected to verify the key-usage or
    -- extended-key-usage extensions of the end-entity certificate.
    -- Key usage depends on the dynamically-selected cipher and this
    -- part should not be cached.  Both checks are performed by the
    -- library internally after this function accepts the chain.
    --
    -- Default: 'validateDefault'
    , onSuggestALPN :: IO (Maybe [ByteString])
    -- ^ This action is called when the client sends ClientHello
    --   to determine ALPN values such as @["h2", "http/1.1"]@.
    --
    -- Default: returns 'Nothing'
    , onCustomFFDHEGroup :: DHParams -> DHPublic -> IO GroupUsage
    -- ^ This action is called to validate DHE parameters when the
    --   server selected a finite-field group not part of the
    --   "Supported Groups Registry" or not part of 'supportedGroups'
    --   list.
    --
    --   With TLS 1.3 custom groups have been removed from the
    --   protocol, so this callback is only used when the version
    --   negotiated is 1.2.
    --
    --   The default behavior with (dh_p, dh_g, dh_size) and pub is as
    --   follows:
    --
    --   (1) rejecting if dh_p is even
    --   (2) rejecting unless 1 < dh_g && dh_g < dh_p - 1
    --   (3) rejecting unless 1 < pub && pub < dh_p - 1
    --   (4) rejecting if dh_size < 1024 (to prevent Logjam attack)
    --
    --   See RFC 7919 section 3.1 for recommendations.
    , onServerFinished :: Information -> IO ()
    -- ^ When a handshake is done, this hook can check 'Information'.
    --
    -- Default: does nothing
    , onSelectKeyShareGroups :: [Group] -> [Group]
    -- ^ A function to select groups in "key_share" by TLS 1.3 client.
    --
    --   Client's 'supportedGroups' is passed as the 1st argument.
    --   The result is put in the order of 'supportedGroups', and
    --   groups not in it are dropped (RFC 9846 Section 4.3.8).
    --
    --   The default function specifies a pair of hybrid (classical +
    --   post quantum) group and classical group to transit from
    --   classical key exchange to hybrid key exchange. With the
    --   default value of 'supportedGroups', X25519MLKEM768 and X25519
    --   are chosen.
    --
    --   Middleboxes may drop a ClientHello that contains large
    --   X25519MLKEM768. In such environment, @filter (== X25519)@,
    --   which selects X25519 only, is maybe a good candidate.
    --
    --   In the case where X25519 is only contained in "key_share", a
    --   wise server without nasty middleboxes may ask the client to
    --   send X25519MLKEM768 via HelloRetryRequest as X25519MLKEM768 is
    --   specified in "supported_groups".
    --
    --   Default: the first hybrid group and the first other group
    --
    --   @since 2.2.3
    }

defaultOnSelectKeyShareGroups :: [Group] -> [Group]
defaultOnSelectKeyShareGroups groups = take 1 hs ++ take 1 es
  where
    (hs, es) = partition isHybrid groups

isHybrid :: Group -> Bool
isHybrid X25519MLKEM768 = True
isHybrid P256MLKEM768 = True
isHybrid P384MLKEM1024 = True
isHybrid _ = False

defaultClientHooks :: ClientHooks
defaultClientHooks =
    ClientHooks
        { onCertificateRequest = \_ -> return Nothing
        , onServerCertificate = validateDefault
        , onSuggestALPN = return Nothing
        , onCustomFFDHEGroup = defaultGroupUsage 1024
        , onServerFinished = \_ -> return ()
        , onSelectKeyShareGroups = defaultOnSelectKeyShareGroups
        }

instance Show ClientHooks where
    show _ = "ClientHooks"
instance Default ClientHooks where
    def = defaultClientHooks

-- | A set of callbacks run by the server for various corners of the TLS establishment
data ServerHooks = ServerHooks
    { onClientCertificate :: CertificateChain -> IO CertificateUsage
    -- ^ This action is called when a client certificate chain is
    -- received from the client.  When it returns a
    -- 'CertificateUsageReject' value, the handshake is aborted.
    --
    -- The function is not expected to verify the key-usage extension
    -- of the certificate.  This verification is performed by the
    -- library internally.
    --
    -- Default: returns the following:
    --
    -- @
    -- CertificateUsageReject (CertificateRejectOther "no client certificates expected")
    -- @
    , onUnverifiedClientCert :: IO Bool
    -- ^ This action is called when the client certificate cannot be
    -- verified. Return 'True' to accept the certificate anyway, or
    -- 'False' to fail verification.
    --
    -- Default: returns 'False'
    , onCipherChoosing :: Version -> [Cipher] -> Cipher
    -- ^ Allow the server to choose the cipher relative to the
    -- negotiated version and the ciphers in common with the client.
    -- They are in the order of 'supportedCiphers', or in the client's
    -- order with 'supportedClientCipherOrder'.
    --
    -- The list is never empty, and the result must be one of it.
    --
    -- Default: taking the head of ciphers.
    , onServerNameIndication :: Maybe HostName -> IO Credentials
    -- ^ Allow the server to indicate additional credentials to be
    -- used depending on the host name indicated by the client.
    --
    -- This is most useful for transparent proxies where credentials
    -- must be generated on the fly according to the host the client
    -- is trying to connect to.
    --
    -- Returned credentials may be ignored if a client does not
    -- support the signature algorithms used in the certificate chain.
    --
    -- Default: returns 'mempty'
    , onNewHandshake :: Measurement -> IO Bool
    -- ^ At each new handshake, we call this hook to see if we allow
    -- the handshake to happen.
    --
    -- Default: returns 'True'
    , onALPNClientSuggest :: Maybe ([ByteString] -> IO ByteString)
    -- ^ Allow the server to choose an application layer protocol
    --   suggested from the client through the ALPN (Application Layer
    --   Protocol Negotiation) extension.  If the server supports no
    --   protocols that the client advertises, an empty 'ByteString'
    --   should be returned.
    --
    -- Default: 'Nothing'
    , onEncryptedExtensionsCreating :: [ExtensionRaw] -> IO [ExtensionRaw]
    -- ^ Allow to modify extensions to be sent in EncryptedExtensions
    --  of TLS 1.3.
    --
    -- Default: 'return'
    , onSelectKeyShare
        :: [[Group]]
        -> [Group]
        -> [Group]
        -> IO (Maybe Group, Bool)
    -- ^ A function to select one key share by TLS 1.3 server.
    --
    -- The 1st argument is server's 'supportedGroupsTLS13'.
    -- The 2nd argument is client's groups in "supported_groups".
    -- The 3rd argument is client's groups in "key_share".
    --
    -- 'True' in the result indicates sending a hello retry request
    -- with this group.
    --
    -- The default function targets @[Group]@ in the first argument in
    -- order.  If there is a common group among the "key_share"
    -- groups, it will use that group for key exchange.
    -- Alternatively, if there is a common group among the
    -- "supported_groups" groups, it will instruct to send the
    -- HelloRetryRequest using that group.  Otherwise, it will check
    -- the next @[Group]@.
    --
    -- @since 2.2.3
    , onAccept0RTT :: SessionData -> IO Bool
    -- ^ Whether to accept 0-RTT with the session being resumed, once
    -- everything else allows it.  'False' refuses the early data but not
    -- the resumption.  QUIC refuses 0-RTT when the transport parameters
    -- it remembered do not hold any more (RFC 9000 Sec 7.4.1), and can
    -- keep them in 'sessionAppData'.
    --
    -- Default: @\_ -> return True@
    --
    -- @since 2.5.1
    }

-- | Default value for 'ServerHooks'
defaultServerHooks :: ServerHooks
defaultServerHooks =
    ServerHooks
        { onClientCertificate = \_ ->
            return $
                CertificateUsageReject $
                    CertificateRejectOther "no client certificates expected"
        , onUnverifiedClientCert = return False
        , onCipherChoosing = \_ ccs -> case ccs of
            [] -> error "onCipherChoosing"
            c : _ -> c
        , onServerNameIndication = \_ -> return mempty
        , onNewHandshake = \_ -> return True
        , onALPNClientSuggest = Nothing
        , onEncryptedExtensionsCreating = return
        , onSelectKeyShare = defaultOnSelectKeyShare
        , onAccept0RTT = \_ -> return True
        }

instance Show ServerHooks where
    show _ = "ServerHooks"
instance Default ServerHooks where
    def = defaultServerHooks

defaultOnSelectKeyShare
    :: [[Group]] -- Server groups
    -> [Group] -- Client's groups in "supported_groups"
    -> [Group] -- Client's groups in "key_share"
    -> IO (Maybe Group, Bool)
defaultOnSelectKeyShare serverSupportedLoL clientSupportedGroups clientKeyShareGroups = go serverSupportedLoL
  where
    go [] = return (Nothing, False)
    go (gs : gss) = case gs `intersect` clientKeyShareGroups of
        [] -> case gs `intersect` clientSupportedGroups of
            [] -> go gss
            h : _ -> return (Just h, True)
        g : _ -> return (Just g, False)

-- | Information related to a running context, e.g. current cipher
data Information = Information
    { infoVersion :: Version
    -- ^ The negotiated version.
    , infoCipher :: Cipher
    -- ^ The negotiated cipher.
    , infoCompression :: Compression
    -- ^ The negotiated compression.
    , infoMainSecret :: Maybe ByteString
    -- ^ The main secret of TLS 1.2.
    , infoExtendedMainSecret :: Bool
    -- ^ Whether the extended main secret is used in TLS 1.2.
    , infoClientRandom :: Maybe ClientRandom
    -- ^ The random of ClientHello.
    , infoServerRandom :: Maybe ServerRandom
    -- ^ The random of ServerHello.
    , infoSupportedGroup :: Maybe Group
    -- ^ The group used for the key exchange.
    , infoTLS12Resumption :: Bool
    -- ^ Whether the TLS 1.2 session was resumed.
    , infoTLS13HandshakeMode :: Maybe HandshakeMode13
    -- ^ The handshake mode of TLS 1.3.
    , infoIsEarlyDataAccepted :: Bool
    -- ^ Whether the early data of TLS 1.3 was accepted.
    , infoIsECHAccepted :: Bool
    -- ^ Whether Encrypted Client Hello was accepted.
    , infoServerSignatureScheme :: Maybe SignatureScheme
    -- ^ The scheme of the server's signature: ServerKeyExchange in TLS 1.2,
    -- CertificateVerify in TLS 1.3.  'Nothing' on resumption.
    , infoClientSignatureScheme :: Maybe SignatureScheme
    -- ^ The scheme of the client's CertificateVerify.  'Nothing' without a
    -- client certificate or on resumption.
    }
    deriving (Show, Eq)

-- | Limitations for security.
--
-- @since 2.1.7
data Limit = Limit
    { limitRecordSize :: Maybe Int
    -- ^ Record size limit defined in RFC 8449.
    --
    -- If 'Nothing', the "record_size_limit" extension is not used.
    --
    -- In the case of 'Just': A client sends the "record_size_limit"
    -- extension with this value to the server. A server sends back
    -- this extension with its own value if a client sends the
    -- extension. When negotiated, both my limit and peer's limit are
    -- enabled for protected communication.
    --
    -- Default: 'Nothing'
    , limitHandshakeFragment :: Int
    -- ^ The number of records that may carry a handshake message before
    -- the one that completes it.  A peer may split a message into records
    -- as small as one byte, and each is held until the message is complete.
    --
    -- Default: 2048
    , limitKeyUpdate :: Maybe Int
    -- ^ Maximum number of consecutive TLS 1.3 KeyUpdate messages accepted
    -- without intervening non-empty application data.  This bounds the CPU
    -- work and response amplification a peer can trigger while application
    -- code is blocked inside 'Network.TLS.recvData'.  'Nothing' and non-positive values
    -- disable the limit; they do not disable KeyUpdate processing.
    --
    -- Default: @Just 32@
    , limitRecordsPerKey :: Maybe Word64
    -- ^ The number of TLS 1.3 records sent under a set of keys, after which
    -- they are updated with KeyUpdate (RFC 9846 Section 5.5).  Early data,
    -- which cannot update its keys, is refused there.  'Nothing' means the
    -- limit for the cipher: 2^24 for AES and 2^62 for ChaCha20-Poly1305.
    --
    -- Default: 'Nothing'
    --
    -- @since 2.5.0
    }
    deriving (Eq, Show)

-- | Default value for 'Limit'.
defaultLimit :: Limit
defaultLimit =
    Limit
        { limitRecordSize = Nothing
        , limitHandshakeFragment = 2048
        , limitKeyUpdate = Just 32
        , limitRecordsPerKey = Nothing
        }
