{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RecordWildCards #-}

module ECHSpec (spec) where

import Control.Concurrent.Async
import Control.Monad
import Data.ByteString (ByteString)
import qualified Data.ByteString as B
import qualified Data.ByteString.Base64 as B64
import qualified Data.ByteString.Char8 as C8
import qualified Data.ByteString.Lazy as L
import Data.IORef
import Data.Maybe
import Network.TLS
import Network.TLS.ECH.Config
import Network.TLS.Extra.Cipher
import Network.TLS.Internal
import Test.Hspec
import Test.Hspec.QuickCheck
import Test.QuickCheck

import API
import Arbitrary
import Run
import Session

spec :: Spec
spec = do
    describe "ECH" $ do
        prop "can handshake with TLS 1.3 Full" handshake13_full
        prop "can handshake with TLS 1.3 HRR" handshake13_hrr
        prop "can handshake with TLS 1.3 PSK" handshake13_psk
        prop "can handshake with TLS 1.3 PSK ticket" handshake13_psk_ticket
        prop "can handshake with TLS 1.3 PSK -> HRR" handshake13_psk_fallback
        prop "can handshake with TLS 1.3 0RTT" handshake13_0rtt
        prop "can handshake with TLS 1.3 0RTT -> PSK" handshake13_0rtt_fallback
        prop "can handshake with TLS 1.3 EC groups" handshake13_ec
        prop "can handshake with TLS 1.3 FFDHE groups" handshake13_ffdhe
        prop "can handshake with sharedHelloExtensions" $
            shared_extensions [X25519] FullHandshake
        prop "can handshake with sharedHelloExtensions HRR" $
            shared_extensions [P256, X25519] HelloRetryRequest
        prop "can handshake with sharedHelloExtensions PSK" shared_extensions_psk
    describe "ECH greasing" $ do
        prop "sends greasing ECH" handshake13_greasing
        prop "sends greasing ECH HRR" handshake13_greasing_hrr
        prop "can handshake without ECHConfig" $ greasing [X25519] FullHandshake
        prop "can handshake without ECHConfig HRR" $
            greasing [P256, X25519] HelloRetryRequest
        prop "can handshake without ECHConfig PSK" greasing_psk
        prop "can handshake without ECHConfig TLS 1.2" greasing_tls12
    describe "ECH privacy" $ do
        prop "sends no ClientHello if HPKE fails" hpke_failure
        prop "sends no TLS 1.3 ticket in the clear" private_ticket
        prop "offers no TLS 1.2 session" private_tls12_session
    describe "ECHConfigList decoding" $ do
        it "decodes a list" $
            length <$> decodeECHConfigList echConfListRaw `shouldBe` Just 1
        it "refuses data after the list" $
            decodeECHConfigList (B.snoc echConfListRaw 0) `shouldBe` Nothing
        it "does not take a config longer than its contents" $
            decodeECHConfigList (list [version13 <> opaque16 (B.snoc echConfBody 0)])
                `shouldSatisfy` maybe True null
        it "refuses a config that runs past the list" $
            decodeECHConfigList (B.pack [0, 0x42] <> echConf) `shouldBe` Nothing
        it "ignores a config of an unknown version" $
            decodeECHConfigList (list [B.pack [0xfe, 0x0e] <> opaque16 "x", echConf])
                `shouldBe` decodeECHConfigList echConfListRaw

--------------------------------------------------------------

newtype CSP13 = CSP13 (ClientParams, ServerParams) deriving (Show)

instance Arbitrary CSP13 where
    arbitrary = CSP13 <$> arbitraryPairParams13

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
            setParams
                ( cli{clientSupported = cliSupported}
                , srv{serverSupported = svrSupported}
                )
    runTLSSimple13ECH params FullHandshake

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
            setParams
                ( cli{clientSupported = cliSupported}
                , srv{serverSupported = svrSupported}
                )
    runTLSSimple13ECH params HelloRetryRequest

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
            setParams
                ( cli{clientSupported = cliSupported}
                , srv{serverSupported = svrSupported}
                )

    sessionRefs <- twoSessionRefs
    let sessionManagers = twoSessionManagers sessionRefs

    let params = setPairParamsSessionManagers sessionManagers params0

    runTLSSimple13ECH params HelloRetryRequest

    -- and resume
    sessionParams <- readClientSessionRef sessionRefs
    expectJust "session param should be Just" sessionParams
    let params2 = setPairParamsSessionResuming (fromJust sessionParams) params

    runTLSSimple13ECH params2 PreSharedKey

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
            setParams
                ( cli{clientSupported = cliSupported}
                , srv{serverSupported = svrSupported}
                )

    sessionRefs <- twoSessionRefs
    let sessionManagers0 = twoSessionManagers sessionRefs
        sessionManagers = (fst sessionManagers0, oneSessionTicket)

    let params = setPairParamsSessionManagers sessionManagers params0

    runTLSSimple13ECH params HelloRetryRequest

    -- and resume
    sessionParams <- readClientSessionRef sessionRefs
    expectJust "session param should be Just" sessionParams
    let params2 = setPairParamsSessionResuming (fromJust sessionParams) params

    runTLSSimple13ECH params2 PreSharedKey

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
            setParams
                ( cli{clientSupported = cliSupported}
                , srv{serverSupported = svrSupported}
                )

    sessionRefs <- twoSessionRefs
    let sessionManagers = twoSessionManagers sessionRefs

    let params = setPairParamsSessionManagers sessionManagers params0

    runTLSSimple13ECH params HelloRetryRequest

    -- resumption fails because GCM cipher is not supported anymore, full
    -- handshake is not possible because X25519 has been removed, so we are
    -- back with P256 after hello retry
    sessionParams <- readClientSessionRef sessionRefs
    expectJust "session param should be Just" sessionParams
    let (cli2, srv2) = setPairParamsSessionResuming (fromJust sessionParams) params
        srv2' = srv2{serverSupported = svrSupported'}
        svrSupported' =
            defaultSupported
                { supportedCiphers = [cipher13_AES_128_CCM_SHA256]
                , supportedGroups = [P256]
                , supportedGroupsTLS13 = [[P256]]
                }

    runTLSSimple13ECH (cli2, srv2') HelloRetryRequest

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
            setParams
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

    runTLSSimple13ECH params HelloRetryRequest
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

        runTLS0RTTech params2 RTT0 earlyData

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
            setParams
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
    runTLSSimple13ECH params0 mode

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
                then runTLS0RTTech params1 PreSharedKey earlyData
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
            setParams
                ( cli{clientSupported = cliSupported}
                , srv{serverSupported = svrSupported}
                )
    runTLSSimple13ECH params FullHandshake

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
            setParams
                ( cli{clientSupported = cliSupported}
                , srv{serverSupported = svrSupported}
                )
    runTLSSimple13ECH params FullHandshake

handshake13_greasing :: CSP13 -> IO ()
handshake13_greasing (CSP13 (cli, srv)) = do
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
            ( cli
                { clientSupported = cliSupported
                , clientUseECH = True
                , clientShared = (clientShared cli){sharedECHConfigList = echConfList}
                }
            , srv{serverSupported = svrSupported}
            )
    (clientMessages, _) <- runTLSCaptureFail params
    let isGreasing (ExtensionRaw eid _) = eid == EID_EncryptedClientHello
        eeMessagesHaveExt =
            [ any isGreasing chExtensions
            | ClientHello CH{..} <- clientMessages
            ]
    eeMessagesHaveExt `shouldBe` [True]

handshake13_greasing_hrr :: CSP13 -> IO ()
handshake13_greasing_hrr (CSP13 (cli, srv)) = do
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
            ( cli
                { clientSupported = cliSupported
                , clientUseECH = True
                , clientShared = (clientShared cli){sharedECHConfigList = echConfList}
                }
            , srv{serverSupported = svrSupported}
            )
    (clientMessages, _) <- runTLSCaptureFail params
    let isGreasing (ExtensionRaw eid _) = eid == EID_EncryptedClientHello
        eeMessagesHaveExt =
            [ any isGreasing chExtensions
            | ClientHello CH{..} <- clientMessages
            ]
    eeMessagesHaveExt `shouldBe` [True, True]

-- GREASE: 'clientUseECH' without 'sharedECHConfigList'.
greasingParams :: [Group] -> CSP13 -> (ClientParams, ServerParams)
greasingParams groups (CSP13 (cli, srv)) =
    ( cli{clientSupported = supported groups, clientUseECH = True}
    , srv{serverSupported = (supported [X25519]){supportedGroupsTLS13 = [[X25519]]}}
    )

supported :: [Group] -> Supported
supported groups =
    defaultSupported
        { supportedCiphers = [cipher13_AES_128_GCM_SHA256]
        , supportedGroups = groups
        }

greasing :: [Group] -> HandshakeMode13 -> CSP13 -> IO ()
greasing groups mode csp = runTLSSimple13 (greasingParams groups csp) mode

greasing_psk :: CSP13 -> IO ()
greasing_psk csp = do
    (params, session) <- establish runTLSSimple13 $ greasingParams [X25519] csp
    runTLSSimple13 (setPairParamsSessionResuming session params) PreSharedKey

greasing_tls12 :: CSP13 -> IO ()
greasing_tls12 csp = runTLSPredicate (cli', srv') isTLS12
  where
    (cli, srv) = greasingParams [X25519] csp
    ciphers = [cipher13_AES_128_GCM_SHA256, cipher_ECDHE_RSA_WITH_AES_128_GCM_SHA256]
    cli' = cli{clientSupported = (clientSupported cli){supportedCiphers = ciphers}}
    srv' =
        srv
            { serverSupported =
                (serverSupported srv)
                    { supportedCiphers = ciphers
                    , supportedVersions = [TLS12]
                    }
            }
    isTLS12 = maybe False ((== TLS12) . infoVersion)

--------------------------------------------------------------

echParams :: CSP13 -> (ClientParams, ServerParams)
echParams (CSP13 (cli, srv)) =
    setParams
        ( cli{clientSupported = supported [X25519]}
        , srv{serverSupported = (supported [X25519]){supportedGroupsTLS13 = [[X25519]]}}
        )

-- QUIC sends its transport parameters in this way.
withSharedExtensions
    :: (ClientParams, ServerParams) -> (ClientParams, ServerParams)
withSharedExtensions (cli, srv) =
    (cli{clientShared = (clientShared cli){sharedHelloExtensions = exts}}, srv)
  where
    exts = [ExtensionRaw EID_QuicTransportParameters "abc", ExtensionRaw (ExtensionID 0xfff0) ""]

shared_extensions :: [Group] -> HandshakeMode13 -> CSP13 -> IO ()
shared_extensions groups mode csp = runTLSSimple13ECH params mode
  where
    (cli, srv) = withSharedExtensions $ echParams csp
    params = (cli{clientSupported = supported groups}, srv)

shared_extensions_psk :: CSP13 -> IO ()
shared_extensions_psk csp = do
    (params, session) <- establish runTLSSimple13ECH $ withSharedExtensions $ echParams csp
    runTLSSimple13ECH (setPairParamsSessionResuming session params) PreSharedKey

-- A session with a ticket, and the parameters it was made with.
establish
    :: ((ClientParams, ServerParams) -> HandshakeMode13 -> IO ())
    -> (ClientParams, ServerParams)
    -> IO ((ClientParams, ServerParams), (SessionID, SessionData))
establish run params0 = do
    sessionRefs <- twoSessionRefs
    let managers = (fst (twoSessionManagers sessionRefs), oneSessionTicket)
        params = setPairParamsSessionManagers managers params0
    run params FullHandshake
    msession <- readClientSessionRef sessionRefs
    expectJust "session param should be Just" msession
    return (params, fromJust msession)

-- | Running a handshake and an exchange, and returning what the client sent.
captureClient
    :: (ClientParams, ServerParams) -> (Context -> IO ()) -> IO ByteString
captureClient params client = do
    ref <- newIORef []
    let wrap b = b{backendSend = \bs -> modifyIORef' ref (bs :) >> backendSend b bs}
    withPairContextWith (wrap, id) params $ \(cCtx, sCtx) ->
        withAsync (handshake sCtx >> recvData sCtx >>= sendData sCtx . L.fromStrict) $ \_ ->
            client cCtx
    B.concat . reverse <$> readIORef ref

exchange :: Context -> IO ()
exchange ctx = do
    handshake ctx
    sendData ctx "x"
    recvDataAssert ctx "x"
    accepted <- fmap infoIsECHAccepted <$> contextGetInformation ctx
    accepted `shouldBe` Just True

hpke_failure :: CSP13 -> IO ()
hpke_failure csp = do
    sent <- captureClient (cli', srv) (\ctx -> handshake ctx `shouldThrow` anyTLS)
    -- Only an alert: 21 is its content type.
    B.take 1 sent `shouldSatisfy` (`elem` ["", B.singleton 21])
    sent `shouldNotSatisfy` (C8.pack name `B.isInfixOf`)
  where
    (cli, srv) = echParams csp
    name = "private.example"
    cli' =
        cli
            { clientServerIdentification = (name, "")
            , clientShared = (clientShared cli){sharedECHConfigList = badConfList}
            }
    -- X25519 refuses this public key.
    badConfList =
        fromJust $
            decodeECHConfigList $
                B.take 11 echConfListRaw <> B.replicate 32 0 <> B.drop 43 echConfListRaw
    anyTLS :: Selector TLSException
    anyTLS = const True

private_ticket :: CSP13 -> IO ()
private_ticket csp = do
    (params, session@(ticket, _)) <- establish runTLSSimple13ECH $ echParams csp
    sent <-
        captureClient (setPairParamsSessionResuming session params) $ \ctx -> do
            exchange ctx
            mode <- (>>= infoTLS13HandshakeMode) <$> contextGetInformation ctx
            mode `shouldBe` Just PreSharedKey
    sent `shouldNotSatisfy` (ticket `B.isInfixOf`)

private_tls12_session :: CSP13 -> IO ()
private_tls12_session csp = do
    (params, (ticket, sdata0)) <- establish runTLSSimple13ECH $ echParams csp
    let sdata = sdata0{sessionVersion = TLS12, sessionGroup = Nothing}
        sid = B.take 32 ticket
    forM_ [(ticket, [ticket, toSessionID ticket]), (sid, [sid])] $ \(ident, secrets) -> do
        sent <- captureClient (setPairParamsSessionResuming (ident, sdata) params) exchange
        forM_ secrets $ \secret -> sent `shouldNotSatisfy` (secret `B.isInfixOf`)

expectJust :: String -> Maybe a -> Expectation
expectJust tag mx = case mx of
    Nothing -> expectationFailure tag
    Just _ -> return ()

setParams :: (ClientParams, ServerParams) -> (ClientParams, ServerParams)
setParams (cli, srv) = (cli', srv')
  where
    cli' =
        cli
            { clientUseECH = True
            , clientShared = (clientShared cli){sharedECHConfigList = echConfList}
            }
    srv' =
        srv
            { serverECHKey = echKey
            , serverShared = (serverShared srv){sharedECHConfigList = echConfList}
            }

echKey :: [(ConfigId, ByteString)]
echKey = [(0, B64.decodeLenient "GAl/YqzDDnssODe5t+2xlQsbSv26kNlfJ0D+nZbK62I=")]

echConfList :: ECHConfigList
echConfList = fromJust $ decodeECHConfigList echConfListRaw

-- An ECHConfigList of one ECHConfig, its version and its contents.
echConfListRaw, echConf, version13, echConfBody :: ByteString
echConfListRaw =
    B64.decodeLenient
        "AEP+DQA/AAAgACDGNVZWrmqQfzAuYGJNa8+OEc6zaUfzd0ltyJQ2y1U2AwAEAAEAAQAQcHVibGljLWxvY2FsaG9zdAAA"
echConf = B.drop 2 echConfListRaw
version13 = B.take 2 echConf
echConfBody = B.drop 4 echConf

opaque16 :: ByteString -> ByteString
opaque16 bs =
    B.pack [fromIntegral (B.length bs `div` 256), fromIntegral (B.length bs)] <> bs

list :: [ByteString] -> ByteString
list = opaque16 . B.concat
