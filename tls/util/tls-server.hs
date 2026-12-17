{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RecordWildCards #-}

module Main where

import Control.Concurrent.STM
import qualified Control.Exception as E
import Data.IORef
import qualified Data.Map.Strict as M
import Data.X509.CertificateStore
import Network.Run.TCP
import Network.TLS
import Network.TLS.ECH.Config
import Network.TLS.Extra.Cipher
import Network.TLS.Extra.CipherCBC
import Network.TLS.Extra.FFDHE
import Network.TLS.Internal
import System.Console.GetOpt
import System.Environment (getArgs)
import System.Exit
import System.IO
import System.X509
import Text.Read (readMaybe)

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
    , optIdleTimeout :: Maybe Int
    , optGrace :: Maybe (Maybe Int)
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
        , optIdleTimeout = Just 30
        , optGrace = Nothing
        }

options :: [OptDescr (Options -> Options)]
options =
    [ Option
        ['a']
        ["client-auth"]
        (NoArg (\o -> o{optClientAuth = True}))
        "require client authentication"
    , Option
        ['d']
        ["debug"]
        (NoArg (\o -> o{optDebugLog = True}))
        "print debug info"
    , Option
        ['v']
        ["show-content"]
        (NoArg (\o -> o{optShow = True}))
        "print downloaded content"
    , Option
        ['l']
        ["key-log-file"]
        (ReqArg (\file o -> o{optKeyLogFile = Just file}) "<file>")
        "a file to store negotiated secrets"
    , Option
        ['g']
        ["groups"]
        (ReqArg (\gs o -> o{optGroups = Just $ readGroups gs}) "<groups>")
        "groups for key exchange"
    , Option
        ['c']
        ["cert"]
        (ReqArg (\fl o -> o{optCertFile = fl}) "<file>")
        "certificate file"
    , Option
        ['k']
        ["key"]
        (ReqArg (\fl o -> o{optKeyFile = fl}) "<file>")
        "key file"
    , Option
        ['t']
        ["trusted-anchor"]
        (ReqArg (\fl o -> o{optTrustedAnchor = Just fl}) "<file>")
        "trusted anchor file"
    , Option
        []
        ["ech-config"]
        (ReqArg (\fl o -> o{optECHConfigFile = Just fl}) "<file>")
        "ECH config file"
    , Option
        []
        ["ech-key"]
        (ReqArg (\fl o -> o{optECHKeyFile = Just fl}) "<file>")
        "ECH key file"
    , Option
        []
        ["trace-key"]
        (NoArg (\o -> o{optTraceKey = True}))
        "Trace transcript hash"
    , Option
        []
        ["use-weak-ciphers"]
        (NoArg (\o -> o{optUseWeakCiphers = True}))
        "accept deprecated ciphers and relax checks (for tlsfuzzer)"
    , Option
        []
        ["server-name"]
        (ReqArg (\n o -> o{optServerName = Just n}) "<name>")
        "refuse other names in SNI with unrecognized_name"
    , Option
        ['I']
        ["idle-timeout"]
        (ReqArg (\n o -> o{optIdleTimeout = readMaybe n}) "<seconds>")
        "give up on a client silent for this long (default 30, none with 0)"
    , Option
        ['G']
        ["grace"]
        (ReqArg (\n o -> o{optGrace = Just $ readMaybe n}) "<seconds>")
        "on a stop, kill connections still there after this (default: wait)"
    ]

usage :: String
usage = "Usage: tls-server [OPTION] addr port"

showUsageAndExit :: String -> IO a
showUsageAndExit msg = do
    putStrLn msg
    putStrLn $ usageInfo usage options
    exitWith $ ExitFailure 2

serverOpts :: [String] -> IO (Options, [String])
serverOpts argv =
    case getOpt Permute options argv of
        (o, n, []) -> return (foldl (flip id) defaultOptions o, n)
        (_, _, errs) -> showUsageAndExit $ concat errs

main :: IO ()
main = reportingIOErrors $ do
    hSetBuffering stdout NoBuffering
    args <- getArgs
    (Options{..}, ips) <- serverOpts args
    (host, port) <- case ips of
        [h, p] -> return (h, p)
        _ -> showUsageAndExit "cannot recognize <addr> and <port>\n"
    idleTimeout <-
        maybe (showUsageAndExit "--idle-timeout takes seconds") return optIdleTimeout
    grace <- case optGrace of
        Nothing -> return Nothing
        Just Nothing -> showUsageAndExit "--grace takes seconds"
        Just g -> return g
    let groups = fromMaybe defaultGroups optGroups
        defaultGroups
            | optUseWeakCiphers = supportedGroups defaultSupported
            -- excluding FFDHE8192 for retry
            | otherwise = FFDHE8192 `delete` supportedGroups defaultSupported
        -- A TLS 1.3 server picks a group from supportedGroupsTLS13, so the
        -- groups given with -g go there too.  Without -g, the default
        -- preference stands.
        groupsTLS13 = maybe (supportedGroupsTLS13 defaultSupported) (: []) optGroups
    when (null groups) $ do
        putStrLn "Error: unsupported groups"
        exitFailure
    smgr <- newSessionManager
    Right cred@(!_cc, !_priv) <- credentialLoadX509 optCertFile optKeyFile
    mstore <- do
        mstore' <- case optTrustedAnchor of
            Nothing -> Just <$> getSystemCertificateStore
            Just file -> readCertificateStore file
        when (isNothing mstore') $ do
            putStrLn "Error: cannot set trusted anchor"
            exitFailure
        return mstore'
    ech <- case optECHKeyFile of
        Nothing -> case optECHConfigFile of
            Nothing -> return ([], [])
            Just _ -> showUsageAndExit "must specify ECH key file, too"
        Just ekeyf -> case optECHConfigFile of
            Nothing -> showUsageAndExit "must specify ECH config file, too"
            Just ecnff -> do
                ekey <- loadECHSecretKeys [ekeyf]
                ecnf <- loadECHConfigList ecnff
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
        giveUp = GiveUp{idle = after idleTimeout, within = after}
        -- The first signal stops the server gracefully, a second one
        -- ends the process.
        settings =
            defaultServerSettings
                { settingsInstallShutdownHandler = \stopServer ->
                    onInterrupt $ do
                        atomically $ writeTVar stopping True
                        stopServer
                , settingsGracefulShutdownTimeout = grace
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
                    mstore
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

getServerParams
    :: Credentials
    -> Bool
    -> [Group]
    -> [[Group]]
    -> SessionManager
    -> (String -> IO ())
    -> Bool
    -> Maybe CertificateStore
    -> ([(Word8, ByteString)], ECHConfigList)
    -> (String -> IO ())
    -> (String -> IO ())
    -> Maybe HostName
    -> ServerParams
getServerParams creds weak groups groupsTLS13 sm keyLog clientAuth mstore (ekey, ecnf) printError traceKey mname =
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
            , sharedCAStore = case mstore of
                Just store -> store
                Nothing -> sharedCAStore defaultShared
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
            , onClientCertificate = case mstore of
                Nothing -> onClientCertificate defaultServerHooks
                Just _
                    | weak -> acceptEmptyCertificate
                    | otherwise ->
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
