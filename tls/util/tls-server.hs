{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RecordWildCards #-}
{-# LANGUAGE ScopedTypeVariables #-}

module Main where

import Control.Concurrent.STM
import qualified Control.Exception as E
import Data.IORef
import qualified Data.Map.Strict as M
import Data.X509.CertificateStore
import Network.ByteOrder (BufferOverrun)
import Network.Run.TCP
import Network.Socket (gracefulClose)
import Network.TLS
import Network.TLS.ECH.Config
import Network.TLS.Extra.Cipher
import Network.TLS.Extra.CipherCBC
import Network.TLS.Extra.FFDHE
import Network.TLS.Internal
import System.Console.GetOpt
import System.Environment (getArgs)
import System.IO
import System.X509

import Common
import Imports
import Server
import Signal

data Options = Options
    { optDebugLog :: Bool
    , optClientAuth :: Bool
    , optShow :: Bool
    , optKeyLogFile :: Maybe FilePath
    , optTrustedAnchor :: Maybe FilePath
    , optGroups :: Maybe [Group]
    , optCertFile :: FilePath
    , optKeyFile :: FilePath
    , optECHConfigFile :: Maybe FilePath
    , optECHKeyFile :: Maybe FilePath
    , optTraceKey :: Bool
    , optUseWeakCiphers :: Bool
    , optServerName :: Maybe HostName
    , optIdleTimeout :: Int
    , optGrace :: Int
    }
    deriving (Show)

defaultOptions :: Options
defaultOptions =
    Options
        { optDebugLog = False
        , optClientAuth = False
        , optShow = False
        , optKeyLogFile = Nothing
        , optTrustedAnchor = Nothing
        , optGroups = Nothing
        , optCertFile = "servercert.pem"
        , optKeyFile = "serverkey.pem"
        , optECHConfigFile = Nothing
        , optECHKeyFile = Nothing
        , optTraceKey = False
        , optUseWeakCiphers = False
        , optServerName = Nothing
        , optIdleTimeout = 30
        , optGrace = 30
        }

options :: [OptDescr (Opt Options)]
options =
    [ Option
        []
        ["client-auth"]
        (NoArg (\o -> Right o{optClientAuth = True}))
        "require client authentication"
    , Option
        ['d']
        ["debug"]
        (NoArg (\o -> Right o{optDebugLog = True}))
        "print debug info"
    , Option
        ['v']
        ["show-content"]
        (NoArg (\o -> Right o{optShow = True}))
        "print downloaded content"
    , Option
        ['l']
        ["key-log-file"]
        (ReqArg (\file o -> Right o{optKeyLogFile = Just file}) "<file>")
        "a file to store negotiated secrets"
    , Option
        ['g']
        ["groups"]
        (ReqArg (groupsArg $ \gs o -> o{optGroups = Just gs}) "<groups>")
        "groups for key exchange"
    , Option
        ['c']
        ["cert"]
        (ReqArg (\fl o -> Right o{optCertFile = fl}) "<file>")
        "certificate file"
    , Option
        ['k']
        ["key"]
        (ReqArg (\fl o -> Right o{optKeyFile = fl}) "<file>")
        "key file"
    , Option
        ['r']
        ["trusted-anchor"]
        (ReqArg (\fl o -> Right o{optTrustedAnchor = Just fl}) "<file>")
        "trusted anchor file"
    , Option
        []
        ["ech-config"]
        (ReqArg (\fl o -> Right o{optECHConfigFile = Just fl}) "<file>")
        "ECH config file"
    , Option
        []
        ["ech-key"]
        (ReqArg (\fl o -> Right o{optECHKeyFile = Just fl}) "<file>")
        "ECH key file"
    , Option
        []
        ["trace-key"]
        (NoArg (\o -> Right o{optTraceKey = True}))
        "trace transcript hash"
    , Option
        []
        ["use-weak-ciphers"]
        (NoArg (\o -> Right o{optUseWeakCiphers = True}))
        "accept deprecated ciphers and relax checks (for tlsfuzzer)"
    , Option
        []
        ["server-name"]
        (ReqArg (\n o -> Right o{optServerName = Just n}) "<name>")
        "refuse other names in SNI with unrecognized_name"
    , Option
        ['I']
        ["idle-timeout"]
        (ReqArg (numArg "idle timeout" $ \n o -> o{optIdleTimeout = n}) "<sec>")
        "give up a connection idle for this (0: never, default: 30)"
    , Option
        ['G']
        ["grace"]
        (ReqArg (numArg "grace" $ \n o -> o{optGrace = n}) "<sec>")
        "wait for connections after a stop (0: close at once, default: 30)"
    ]

usage :: String
usage = "Usage: tls-server [OPTION] addr port"

-- | The usage, followed by the names of the groups.
usageGroups :: String
usageGroups = usage ++ "\n  <groups> = " ++ intercalate "," (map fst namedGroups)

showUsageAndExit :: String -> IO a
showUsageAndExit = exitUsage usageGroups options

serverOpts :: [String] -> IO (Options, [String])
serverOpts = parseOpts usageGroups options defaultOptions

main :: IO ()
main = reportingErrors tlsError $ do
    hSetBuffering stdout NoBuffering
    args <- getArgs
    (Options{..}, ips) <- serverOpts args
    (host, port) <- case ips of
        [h, p] -> return (h, p)
        _ -> showUsageAndExit "cannot recognize <addr> and <port>\n"
    let groups = fromMaybe defaultGroups optGroups
        defaultGroups
            | optUseWeakCiphers = supportedGroups defaultSupported
            -- excluding FFDHE8192 for retry
            | otherwise = FFDHE8192 `delete` supportedGroups defaultSupported
        -- A TLS 1.3 server picks a group from supportedGroupsTLS13, so the
        -- groups given with -g go there too.  Without -g, the default
        -- preference stands.
        groupsTLS13 = maybe (supportedGroupsTLS13 defaultSupported) (: []) optGroups
    smgr <- newSessionManager
    cred@(!_cc, !_priv) <-
        credentialLoadX509 optCertFile optKeyFile
            >>= either (exitError . (("cannot load " ++ optCertFile ++ ": ") ++)) return
    store <- case optTrustedAnchor of
        Nothing -> getSystemCertificateStore
        Just file ->
            readCertificateStore file >>= maybe (exitError $ "cannot read " ++ file) return
    ech <- case optECHKeyFile of
        Nothing -> case optECHConfigFile of
            Nothing -> return ([], [])
            Just _ -> showUsageAndExit "must specify ECH key file, too"
        Just ekeyf -> case optECHConfigFile of
            Nothing -> showUsageAndExit "must specify ECH config file, too"
            Just ecnff -> do
                ekey <- loadECHSecretKeys [ekeyf] `E.catch` broken ekeyf
                ecnf <-
                    loadECHConfigList ecnff
                        `E.catches` [E.Handler (broken ecnff), E.Handler (short ecnff)]
                return (ekey, ecnf)
    let keyLog = getLogger optKeyLogFile
        printError
            | optDebugLog = putStrLn
            | otherwise = \_ -> return ()
        traceKey
            | optTraceKey = putStrLn
            | otherwise = \_ -> return ()
        creds = Credentials [cred]
    makeCipherShowPretty
    stopping <- newTVarIO False
    let stop = readTVar stopping >>= check
        after n = (stop `orElse`) <$> deadline n
        giveUp = GiveUp{idle = after optIdleTimeout, within = after}
        -- The first signal stops the server gracefully, a second one
        -- ends the process.
        settings =
            defaultServerSettings
                { settingsInstallShutdownHandler = \stopServer ->
                    onInterrupt $ do
                        hPutStrLn stderr "stopping"
                        atomically $ writeTVar stopping True
                        stopServer
                , settingsGracefulShutdownTimeout = Just optGrace
                , -- An alert reaches a client still sending, not a reset.
                  settingsClose = \s -> gracefulClose s 5000
                , settingsOnException = \peer e ->
                    when optDebugLog $
                        hPutStrLn stderr $
                            maybe "" ((++ ": ") . show) peer ++ show e
                }
    runTCPServerWithSettings settings (Just host) port $ \sock -> do
        let sparams =
                getServerParams
                    creds
                    optUseWeakCiphers
                    groups
                    groupsTLS13
                    smgr
                    keyLog
                    optClientAuth
                    store
                    ech
                    printError
                    traceKey
                    optServerName
        ctx <- contextNew sock sparams
        when optDebugLog $
            contextHookSetLogging
                ctx
                defaultLogging
                    { loggingPacketSent = putStrLn . ("<< " ++)
                    , loggingPacketRecv = putStrLn . (">> " ++)
                    --                    , loggingIOSent = \bs -> putStrLn $ "{{ " ++ showBytesHex bs
                    --                    , loggingIORecv = \hd bs -> putStrLn $ "}} " ++ show hd ++ " " ++ showBytesHex bs
                    }
        when (optDebugLog || optShow) $ putStrLn "------------------------"
        r <- idle giveUp >>= handshakeWith ctx
        case r of
            Left () -> putStrLn "Handshake...gave up"
            Right () -> do
                when optDebugLog $
                    getInfo ctx >>= printHandshakeInfo
                server ctx giveUp optShow
                -- close_notify is sent even when stopping
                deadline 3 >>= byeWith ctx
    hPutStrLn stderr "stopped"

-- | A broken ECH file, which the parser reports with 'error'.
broken :: FilePath -> E.ErrorCall -> IO a
broken file _ = exitError $ file ++ " is broken"

short :: FilePath -> BufferOverrun -> IO a
short file _ = exitError $ file ++ " is broken"

getServerParams
    :: Credentials
    -> Bool
    -> [Group]
    -> [[Group]]
    -> SessionManager
    -> (String -> IO ())
    -> Bool
    -> CertificateStore
    -> ([(Word8, ByteString)], ECHConfigList)
    -> (String -> IO ())
    -> (String -> IO ())
    -> Maybe HostName
    -> ServerParams
getServerParams creds weak groups groupsTLS13 sm keyLog clientAuth store (ekey, ecnf) printError traceKey mname =
    defaultParamsServer
        { serverSupported = supported
        , serverShared = shared
        , serverHooks = hooks
        , serverDebug = debug
        , serverEarlyDataSize = 2048
        , serverWantClientCert = clientAuth
        , serverECHKey = ekey
        , serverDHEParams = if weak then Just ffdhe2048 else Nothing
        }
  where
    shared =
        defaultShared
            { sharedCredentials = creds
            , sharedSessionManager = sm
            , sharedCAStore = store
            , sharedECHConfigList = ecnf
            , sharedLimit =
                defaultLimit
                    { limitRecordSize = Just 16384
                    }
            }
    supported =
        defaultSupported
            { supportedCiphers = ciphers
            , supportedGroups = groups
            , supportedGroupsTLS13 = groupsTLS13
            , supportedExtendedMainSecret =
                if weak then AllowEMS else supportedExtendedMainSecret defaultSupported
            , supportedClientInitiatedRenegotiation =
                weak || supportedClientInitiatedRenegotiation defaultSupported
            }
    ciphers
        | weak = ciphersuite_default ++ ciphersForFuzzer
        | otherwise = ciphersuite_default
    hooks =
        defaultServerHooks
            { onALPNClientSuggest = Just $ chooseALPN weak
            , onClientCertificate =
                if weak
                    then acceptEmptyCertificate
                    else
                        validateClientCertificate (sharedCAStore shared) (sharedValidationCache shared)
            , onServerNameIndication = checkServerName mname
            }
    debug =
        defaultDebugParams
            { debugKeyLogger = keyLog
            , debugError = printError
            , debugTraceKey = traceKey
            }
    acceptEmptyCertificate cc
        | isNullCertificateChain cc = return CertificateUsageAccept
        | otherwise =
            validateClientCertificate
                (sharedCAStore shared)
                (sharedValidationCache shared)
                cc

----------------------------------------------------------------
-- Deprecated ciphers, accepted only with --use-weak-ciphers.
-- tlsfuzzer uses them in its TLS 1.2 tests.

ciphersForFuzzer :: [Cipher]
ciphersForFuzzer =
    [ cipher_ECDHE_RSA_WITH_AES_128_CBC_SHA
    , cipher_DHE_RSA_WITH_AES_128_CBC_SHA
    , cipher_RSA_WITH_AES_256_CBC_SHA
    , cipher_RSA_WITH_AES_128_CBC_SHA
    , cipher_RSA_WITH_AES_128_CBC_SHA256
    , cipher_DHE_RSA_WITH_AES_128_GCM_SHA256
    , cipher_RSA_WITH_AES_128_GCM_SHA256
    , cipher_RSA_WITH_AES_256_GCM_SHA384
    , cipher_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256
    , cipher13_AES_128_CCM_8_SHA256
    ]
        ++ ciphersuite_pfs_sha2_cbc

-- CBC with HMAC-SHA1, derived from the SHA-2 ones in CipherCBC.
cipher_RSA_WITH_AES_128_CBC_SHA :: Cipher
cipher_RSA_WITH_AES_128_CBC_SHA =
    cipher_DHE_RSA_AES128_SHA256
        { cipherID = 0x002F
        , cipherName = "TLS_RSA_WITH_AES_128_CBC_SHA"
        , cipherHash = SHA1
        , cipherPRFHash = Nothing
        , cipherKeyExchange = CipherKeyExchange_RSA
        , cipherMinVer = Just SSL3
        }

cipher_RSA_WITH_AES_256_CBC_SHA :: Cipher
cipher_RSA_WITH_AES_256_CBC_SHA =
    cipher_DHE_RSA_AES256_SHA256
        { cipherID = 0x0035
        , cipherName = "TLS_RSA_WITH_AES_256_CBC_SHA"
        , cipherHash = SHA1
        , cipherPRFHash = Nothing
        , cipherKeyExchange = CipherKeyExchange_RSA
        , cipherMinVer = Just SSL3
        }

-- tlsfuzzer's test-atypical-padding.py and test-lengths.py use this one
-- for an HMAC-SHA256 record.
cipher_RSA_WITH_AES_128_CBC_SHA256 :: Cipher
cipher_RSA_WITH_AES_128_CBC_SHA256 =
    cipher_DHE_RSA_AES128_SHA256
        { cipherID = 0x003C
        , cipherName = "TLS_RSA_WITH_AES_128_CBC_SHA256"
        , cipherKeyExchange = CipherKeyExchange_RSA
        }

cipher_DHE_RSA_WITH_AES_128_CBC_SHA :: Cipher
cipher_DHE_RSA_WITH_AES_128_CBC_SHA =
    cipher_RSA_WITH_AES_128_CBC_SHA
        { cipherID = 0x0033
        , cipherName = "TLS_DHE_RSA_WITH_AES_128_CBC_SHA"
        , cipherKeyExchange = CipherKeyExchange_DHE_RSA
        , cipherMinVer = Nothing
        }

cipher_ECDHE_RSA_WITH_AES_128_CBC_SHA :: Cipher
cipher_ECDHE_RSA_WITH_AES_128_CBC_SHA =
    cipher_RSA_WITH_AES_128_CBC_SHA
        { cipherID = 0xC013
        , cipherName = "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"
        , cipherKeyExchange = CipherKeyExchange_ECDHE_RSA
        , cipherMinVer = Just TLS10
        }

-- AES-GCM with RSA key exchange, derived from the DHE ones.
cipher_RSA_WITH_AES_128_GCM_SHA256 :: Cipher
cipher_RSA_WITH_AES_128_GCM_SHA256 =
    cipher_DHE_RSA_WITH_AES_128_GCM_SHA256
        { cipherID = 0x009C
        , cipherName = "TLS_RSA_WITH_AES_128_GCM_SHA256"
        , cipherKeyExchange = CipherKeyExchange_RSA
        }

cipher_RSA_WITH_AES_256_GCM_SHA384 :: Cipher
cipher_RSA_WITH_AES_256_GCM_SHA384 =
    cipher_DHE_RSA_WITH_AES_256_GCM_SHA384
        { cipherID = 0x009D
        , cipherName = "TLS_RSA_WITH_AES_256_GCM_SHA384"
        , cipherKeyExchange = CipherKeyExchange_RSA
        }

-- Only HTTP/1.1 is spoken.  With --use-weak-ciphers, the names
-- tlsfuzzer's test-alpn-negotiation.py switches to on renegotiation and
-- resumption are accepted too, in the client's order.
chooseALPN :: Bool -> [ByteString] -> IO ByteString
chooseALPN weak protos = return $ fromMaybe "" $ find (`elem` known) protos
  where
    known
        | weak = ["http/1.1", "h2", "http/2"]
        | otherwise = ["http/1.1"]

-- RFC 6066 Section 3: a server that does not recognize the name may
-- abort with a fatal unrecognized_name, a warning one being NOT
-- RECOMMENDED.
checkServerName :: Maybe HostName -> Maybe HostName -> IO Credentials
checkServerName (Just name) (Just sni)
    | sni /= name =
        E.throwIO $
            Uncontextualized $
                Error_Protocol ("unrecognized name: " ++ sni) UnrecognizedName
checkServerName _ _ = return mempty

newSessionManager :: IO SessionManager
newSessionManager = do
    ref <- newIORef M.empty
    return $
        noSessionManager
            { sessionResume = \key -> do
                M.lookup key <$> readIORef ref
            , sessionResumeOnlyOnce = \key -> do
                M.lookup key <$> readIORef ref
            , -- The session ID doubles as the ticket, so the table
              -- serves resumption by either.
              sessionEstablish = \key val -> do
                atomicModifyIORef' ref $ \m -> (M.insert key val m, Just key)
            , sessionInvalidate = \key -> do
                atomicModifyIORef' ref $ \m -> (M.delete key m, ())
            , sessionUseTicket = True
            }
