{-# LANGUAGE CPP #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RecordWildCards #-}

module Network.TLS.Handshake.Client.ClientHello (
    sendClientHello,
    getPreSharedKeyInfo,
    Groups (..),
) where

import qualified Control.Exception as E
import Control.Monad.IO.Class (liftIO)
import Crypto.HPKE hiding (CipherText, PlainText)
import Data.ByteArray (convert)
import qualified Data.ByteArray as BA
import qualified Data.ByteString as B
import Network.TLS.ECH.Config
import System.Random

#if !MIN_VERSION_random(1,3,0)
import Data.ByteString.Internal (unsafeCreate)
import Foreign.Ptr
import Foreign.Storable
#endif

import Network.TLS.Cipher
import Network.TLS.Context.Internal
import Network.TLS.Crypto
import Network.TLS.Extension
import Network.TLS.Handshake.Client.Common
import Network.TLS.Handshake.Common
import Network.TLS.Handshake.Common13
import Network.TLS.Handshake.Control
import Network.TLS.Handshake.Random
import Network.TLS.Handshake.State
import Network.TLS.Handshake.State13
import Network.TLS.Handshake.TranscriptHash
import Network.TLS.IO
import Network.TLS.Imports
import Network.TLS.Packet hiding (getExtensions)
import Network.TLS.Parameters
import Network.TLS.State
import Network.TLS.Struct
import Network.TLS.Types

----------------------------------------------------------------

data Groups = Groups
    { grpsSupported :: [Group]
    -- ^ For supported_group, head is identical to key_share
    , grpsSelected :: [Group]
    -- ^ For key_share
    }
    deriving (Eq, Show)

----------------------------------------------------------------

sendClientHello
    :: ClientParams
    -> Context
    -> Groups
    -> Maybe (ClientRandom, Session, Version)
    -> PreSharedKeyInfo
    -> IO ClientRandom
sendClientHello cparams ctx grps mparams pskinfo = do
    crand <- generateClientHelloParams mparams -- Inner for ECH
    sendClientHello' cparams ctx grps crand pskinfo
    return crand
  where
    highestVer = maximum $ supportedVersions $ ctxSupported ctx
    tls13 = highestVer >= TLS13
    ems = supportedExtendedMainSecret $ ctxSupported ctx

    -- Client random and session in the second client hello for
    -- retry must be the same as the first one.
    generateClientHelloParams (Just (crand, clientSession, _)) = do
        modifyTLS13State ctx $ \st -> st{tls13stSession = clientSession}
        return crand
    generateClientHelloParams Nothing = do
        crand <- clientRandom ctx
        let paramSession = case clientSessions cparams of
                [] -> Session Nothing
                (sidOrTkt, sdata) : _
                    | sessionVersion sdata >= TLS13 -> Session Nothing
                    -- RFC 9849 Section 6.1: no TLS 1.2 session with ECH.
                    | clientOffersECH cparams -> Session Nothing
                    | ems == RequireEMS && noSessionEMS -> Session Nothing
                    | isTicket sidOrTkt -> Session $ Just $ toSessionID sidOrTkt
                    | otherwise -> Session (Just sidOrTkt)
                  where
                    noSessionEMS = SessionEMS `notElem` sessionFlags sdata
        -- In compatibility mode a client not offering a pre-TLS 1.3
        -- session MUST generate a new 32-byte value
        if tls13 && paramSession == Session Nothing && not (ctxQUICMode ctx)
            then do
                randomSession <- newSession ctx
                modifyTLS13State ctx $ \st -> st{tls13stSession = randomSession}
                return crand
            else do
                modifyTLS13State ctx $ \st -> st{tls13stSession = paramSession}
                return crand

----------------------------------------------------------------

sendClientHello'
    :: ClientParams
    -> Context
    -> Groups
    -> ClientRandom
    -> PreSharedKeyInfo
    -> IO ()
sendClientHello' cparams ctx Groups{..} crand (pskInfo, rtt0info, rtt0) = do
    let ver = if tls13 then TLS12 else highestVer
    clientSession <- tls13stSession <$> getTLS13State ctx
    hrr <- usingState_ ctx getTLS13HRR
    unless hrr $ startHandshake ctx ver crand
    usingState_ ctx $ setVersionIfUnset highestVer
    let cipherIds = map (CipherId . cipherID) ciphers
        mkClientHello exts =
            CH
                { chVersion = ver
                , chRandom = crand
                , chSession = clientSession
                , chCiphers = cipherIds
                , chComps = [0]
                , chExtensions = exts
                }
    setMyRecordLimit ctx $ limitRecordSize $ sharedLimit $ ctxShared ctx
    extensions0 <- catMaybes <$> getExtensions
    let sharedExts = sharedHelloExtensions $ clientShared cparams
        -- dupCompExts requires that ECH and SNI come first.
        (echSniExts, otherExts) = span isEchOrSni extensions0
        extensions1
            | isJust mEchParams = echSniExts ++ sharedExts ++ otherExts
            | otherwise = sharedExts ++ extensions0
    extensions <- adjustPreSharedKeyExt extensions1 $ mkClientHello extensions1
    let ch0 = mkClientHello extensions
    updateTranscriptHashI ctx "ClientHelloI" $ encodeHandshake $ ClientHello ch0
    ch <-
        case mEchParams of
            Just echParams -> do
                let encoded = encodeHandshake $ ClientHello ch0
                usingHState ctx $ setClientHello ch0 [encoded]
                mcrandO <- usingHState ctx getOuterClientRandom
                crandO <- case mcrandO of
                    Nothing -> clientRandom ctx
                    Just x -> return x
                usingHState ctx $ do
                    setClientRandom crandO
                    setOuterClientRandom $ Just crandO
                mpskExt <- randomPreSharedKeyExt
                createEncryptedClientHello ctx ch0 echParams crandO mpskExt
            Nothing -> do
                -- [] will be overridden via
                -- encodeUpdateTranscriptHash12
                usingHState ctx $ setClientHello ch0 []
                return ch0
    -- One write with ChangeCipherSpec: a second one could wait for the
    -- server's delayed ACK of the first.
    mEarlySecInfo <- runPacketFlight ctx $ do
        -- After HelloRetryRequest, it precedes the second ClientHello.
        when (hrr && not (ctxQUICMode ctx)) $ sendChangeCipherSpec13 ctx
        loadPacket12 ctx $ Handshake [ClientHello ch] []
        case rtt0info of
            Nothing -> return Nothing
            Just info -> Just <$> getEarlySecretInfo info
    unless hrr $ contextSync ctx $ SendClientHello mEarlySecInfo
    let sentExtensions = map (\(ExtensionRaw i _) -> i) extensions
    modifyTLS13State ctx $ \st -> st{tls13stSentExtensions = sentExtensions}
  where
    ciphers = supportedCiphers $ ctxSupported ctx
    highestVer = maximum $ supportedVersions $ ctxSupported ctx
    tls13 = highestVer >= TLS13
    ems = supportedExtendedMainSecret $ ctxSupported ctx
    mEchParams
        | clientUseECH cparams =
            lookupECHConfigList
                (supportedHPKE $ clientSupported cparams)
                (sharedECHConfigList $ clientShared cparams)
        | otherwise = Nothing

    isEchOrSni (ExtensionRaw eid _) = eid `elem` [EID_EncryptedClientHello, EID_ServerName]

    -- List of extensions to send in ClientHello, ordered such that we never
    -- terminate with a zero-length extension.  Some buggy implementations
    -- are allergic to an extension with empty data at final position.
    --
    -- Without TLS 1.3, the list ends with extension "signature_algorithms"
    -- with length >= 2 bytes.  When TLS 1.3 is enabled, extensions
    -- "psk_key_exchange_modes" (currently always sent) and "pre_shared_key"
    -- (not always present) have length > 0.
    getExtensions =
        sequence
            [ {- 0xfe0d -} echExt
            , {- 0x00 -} sniExt
            , {- 0x0a -} groupExt
            , {- 0x0b -} ecPointExt
            , {- 0x0d -} signatureAlgExt
            , {- 0x10 -} alpnExt
            , {- 0x17 -} emsExt
            , {- 0x1b -} compCertExt
            , {- 0x1c -} recordSizeLimitExt
            , {- 0x23 -} sessionTicketExt
            , {- 0x2a -} earlyDataExt
            , {- 0x2b -} versionExt
            , {- 0x2c -} cookieExt
            , {- 0x2d -} pskExchangeModeExt
            , {- 0x31 -} postHandshakeAuthExt
            , {- 0x33 -} keyShareExt
            , {- 0xff01 -} secureRenegExt
            , {- 0x29 -} preSharedKeyExt -- MUST be last (RFC 8446)
            ]

    --------------------

    -- RFC 6066 Section 3: HostName is <1..2^16-1>, so no server_name
    -- is sent for an empty name.
    sniExt =
        if clientUseServerNameIndication cparams && not (null sni)
            then do
                usingState_ ctx $ setClientSNI sni
                return $ Just $ toExtensionRaw $ ServerName [ServerNameHostName sni]
            else return Nothing
      where
        sni = fst $ clientServerIdentification cparams

    -- RFC 8446 Sec 4.2.8 says: Each KeyShareEntry value MUST correspond
    -- to a group offered in the "supported_groups" extension and MUST
    -- appear in the same order.
    groupExt = return $ Just $ toExtensionRaw $ SupportedGroups grpsSupported

    ecPointExt =
        return $
            Just $
                toExtensionRaw $
                    EcPointFormatsSupported [EcPointFormat_Uncompressed]

    signatureAlgExt =
        return $
            Just $
                toExtensionRaw $
                    SignatureAlgorithms $
                        supportedHashSignatures $
                            clientSupported cparams

    alpnExt = do
        mprotos <- onSuggestALPN $ clientHooks cparams
        case mprotos of
            Nothing -> return Nothing
            Just protos -> do
                usingState_ ctx $ setClientALPNSuggest protos
                return $ Just $ toExtensionRaw $ ApplicationLayerProtocolNegotiation protos

    emsExt =
        return $
            if ems == NoEMS || all (>= TLS13) (supportedVersions $ ctxSupported ctx)
                then Nothing
                else Just $ toExtensionRaw ExtendedMainSecret

    compCertExt = return $ Just $ toExtensionRaw (CompressCertificate [CCA_Zlib])

    recordSizeLimitExt = case limitRecordSize $ sharedLimit $ ctxShared ctx of
        Nothing -> return Nothing
        Just siz -> return $ Just $ toExtensionRaw $ RecordSizeLimit $ fromIntegral siz

    sessionTicketExt =
        case clientSessions cparams of
            -- A TLS 1.3 ticket goes only in pre_shared_key, which ECH encrypts.
            (sidOrTkt, sdata) : _
                | isTicket sidOrTkt
                , sessionVersion sdata < TLS13
                , not (clientOffersECH cparams) ->
                    return $ Just $ toExtensionRaw $ SessionTicket sidOrTkt
            _
                | clientWantTicket cparams -> return $ Just $ toExtensionRaw $ SessionTicket ""
                | otherwise -> return $ Nothing

    earlyDataExt
        | rtt0 = return $ Just $ toExtensionRaw (EarlyDataIndication Nothing)
        | otherwise = return Nothing

    versionExt
        | clientUseECH cparams && TLS13 `notElem` supportedVersions (ctxSupported ctx) =
            throwCore $ Error_Misc "TLS 1.3 must be specified for Encrypted Client Hello"
        | clientOffersECH cparams =
            return $ Just $ toExtensionRaw $ SupportedVersionsClientHello [TLS13]
        | tls13 = do
            let vers = filter (>= TLS12) $ supportedVersions $ ctxSupported ctx
            return $ Just $ toExtensionRaw $ SupportedVersionsClientHello vers
        | otherwise = return Nothing

    cookieExt = do
        mcookie <- usingState_ ctx getTLS13Cookie
        case mcookie of
            Nothing -> return Nothing
            Just cookie -> return $ Just $ toExtensionRaw cookie

    pskExchangeModeExt
        | tls13 = return $ Just $ toExtensionRaw $ PskKeyExchangeModes [PSK_DHE_KE]
        | otherwise = return Nothing

    postHandshakeAuthExt
        | ctxQUICMode ctx = return Nothing
        | tls13 = return $ Just $ toExtensionRaw PostHandshakeAuth
        | otherwise = return Nothing

    keyShareExt
        | tls13 = do
            retried <- usingState_ ctx getTLS13HRR
            mks <- usingState_ ctx getTLS13KeyShare
            mch <- usingHState ctx getClientHello
            case (retried, mks, mch) of
                -- A HelloRetryRequest without key_share keeps the key shares.
                (True, Nothing, Just (CH{chExtensions = exts}, _))
                    | Just ext <- find (\(ExtensionRaw eid _) -> eid == EID_KeyShare) exts ->
                        return $ Just ext
                _ -> do
                    (grpCpris, ents) <- unzip <$> mapM (makeClientKeyShare ctx) grpsSelected
                    usingHState ctx $ setGroupPrivate grpCpris
                    return $ Just $ toExtensionRaw $ KeyShareClientHello ents
        | otherwise = return Nothing

    secureRenegExt =
        if supportedSecureRenegotiation $ ctxSupported ctx
            then do
                VerifyData cvd <- usingState_ ctx $ getVerifyData ClientRole
                return $ Just $ toExtensionRaw $ SecureRenegotiation cvd ""
            else return Nothing

    -- GREASE is chosen here, so that the PSK binders cover it.  It is
    -- repeated after HelloRetryRequest.
    echExt
        | isJust mEchParams = return $ Just $ toExtensionRaw ECHClientHelloInner
        | clientUseECH cparams = do
            retried <- usingState_ ctx getTLS13HRR
            mch <- usingHState ctx getClientHello
            case mch of
                Just (CH{chExtensions = exts}, _)
                    | retried
                    , Just ext <- find isECH exts ->
                        return $ Just ext
                _ -> Just <$> greasingEchExt
        | otherwise = return Nothing
      where
        isECH (ExtensionRaw eid _) = eid == EID_EncryptedClientHello

    preSharedKeyExt
        | null pskInfo = return Nothing
        | otherwise = do
            let pskIdentities = [PskIdentity x obfAge | (x, _, _, obfAge) <- pskInfo]
                -- Zeros are place holders.
                -- adjustPreSharedKeyExt will replace them.
                binders = [convert $ cZero choice | (_, _, choice, _) <- pskInfo]
                offeredPsks = PreSharedKeyClientHello pskIdentities binders
            return $ Just $ toExtensionRaw offeredPsks

    randomPreSharedKeyExt :: IO (Maybe ExtensionRaw)
    randomPreSharedKeyExt
        | null pskInfo = return Nothing
        | otherwise = do
            let genPsk (x, _, choice, _) = do
                    xR <- getStdRandom $ uniformByteString $ B.length x
                    obfAgeR <- getStdRandom genWord32
                    zeroR <- getStdRandom $ uniformByteString $ BA.length $ cZero choice
                    return (PskIdentity xR obfAgeR, zeroR)
            (pskIdentitiesR, bindersR) <- unzip <$> mapM genPsk pskInfo
            let offeredPsksR = PreSharedKeyClientHello pskIdentitiesR bindersR
            return $ Just $ toExtensionRaw offeredPsksR

    ----------------------------------------

    adjustPreSharedKeyExt exts ch
        | null pskInfo = return exts
        | otherwise = do
            -- Each ticket has its own PSK, and so its own binder.
            let earlySecrets =
                    [ initEarlySecret choice (Just $ sessionSecret sdata)
                    | (_, sdata, choice, _) <- pskInfo
                    ]
            usingHState ctx $ setTLS13EarlySecrets earlySecrets
            let ech = encodeHandshake $ ClientHello ch
                siz = sum [hashDigestSize (cHash choice) + 1 | (_, _, choice, _) <- pskInfo] + 2
            binders <-
                zipWithM
                    ( \earlySecret (_, _, choice, _) -> makePSKBinder ctx earlySecret (cHash choice) siz ech
                    )
                    earlySecrets
                    pskInfo
            let exts' = init exts ++ [adjust (last exts)]
                adjust (ExtensionRaw eid withoutBinders) = ExtensionRaw eid withBinders
                  where
                    withBinders = replacePSKBinder withoutBinders binders
            return exts'

    getEarlySecretInfo choice = do
        let usedCipher = cCipher choice
            usedHash = cHash choice
        -- Early data is protected with the first PSK.
        earlySecret : _ <- usingHState ctx getTLS13EarlySecrets
        earlyKey <- liftIO $ calculateEarlySecret ctx choice (Right earlySecret)
        let clientEarlySecret = pairClient earlyKey
        unless (ctxQUICMode ctx) $ do
            sendChangeCipherSpec13 ctx
            liftIO $ do
                setTxRecordState ctx usedHash usedCipher clientEarlySecret
                setEstablished ctx EarlyDataSending
        -- We set RTT0Sent even in quicMode
        usingHState ctx $ setTLS13RTT0Status RTT0Sent
        return $ EarlySecretInfo usedCipher clientEarlySecret

----------------------------------------------------------------

-- | The PSKs offered, each with its identity, session, cipher and
--   obfuscated ticket age; the cipher of early data; and whether to send it.
type PreSharedKeyInfo =
    ( [(SessionIDorTicket, SessionData, CipherChoice, Second)]
    , Maybe CipherChoice
    , Bool
    )

getPreSharedKeyInfo
    :: ClientParams
    -> Context
    -> IO PreSharedKeyInfo
getPreSharedKeyInfo cparams ctx = do
    -- After HelloRetryRequest, the binders are computed with the hash of
    -- the cipher it chose, so only the PSKs for that hash are offered.
    hrr <- usingState_ ctx getTLS13HRR
    mHrrCipher <-
        if hrr then (>>= hstPendingCipher) <$> getHState ctx else return Nothing
    pskInfo <-
        if tls13
            then catMaybes <$> mapM (getPskEntry mHrrCipher) (clientSessions cparams)
            else return []
    let rtt0info = case pskInfo of
            (_, sdata, choice, _) : _
                | clientUseEarlyData cparams && sessionMaxEarlyDataSize sdata > 0 -> Just choice
            _ -> Nothing
        rtt0 = isJust rtt0info
    return (pskInfo, rtt0info, rtt0)
  where
    ciphers = supportedCiphers $ ctxSupported ctx
    highestVer = maximum $ supportedVersions $ ctxSupported ctx
    tls13 = highestVer >= TLS13

    getPskEntry mHrrCipher (identity, sdata) = case (sCipher, sessionTicketInfo sdata) of
        (Just c, Just tinfo)
            | sessionVersion sdata >= TLS13
            , maybe True (\hc -> cipherHash hc == cipherHash c) mHrrCipher -> do
                age <- getAge tinfo
                return $
                    if isAgeValid age tinfo
                        then
                            Just
                                ( identity
                                , sdata
                                , makeCipherChoice TLS13 c
                                , ageToObfuscatedAge age tinfo
                                )
                        else Nothing
        _ -> return Nothing
      where
        sCipher = findCipher (sessionCipher sdata) ciphers

----------------------------------------------------------------

createEncryptedClientHello
    :: Context
    -> ClientHello
    -> (KDF_ID, AEAD_ID, ECHConfig)
    -> ClientRandom
    -> Maybe ExtensionRaw
    -> IO ClientHello
createEncryptedClientHello ctx ch0@CH{..} echParams@(kdfid, aeadid, conf) crO mpskExt = E.handle hpkeHandler $ do
    let (chExtsO, chExtsI) = dupCompExts (cnfPublicName conf) mpskExt chExtensions
        chI =
            ch0
                { chSession = Session Nothing
                , chExtensions = chExtsI
                }
    Just (func, enc, taglen) <- getHPKE ctx echParams
    let bsI = encodeHandshake' $ ClientHello chI
        padLen = 32 - (B.length bsI .&. 31)
        bsI' = bsI <> B.replicate padLen 0
    let outerZ =
            ECHClientHelloOuter
                { echCipherSuite = (kdfid, aeadid)
                , echConfigId = cnfConfigId conf
                , echEnc = enc
                , echPayload = B.replicate (B.length bsI' + taglen) 0
                }
        echOZ = extensionEncode outerZ
        chExtsOTail = drop 1 chExtsO
        chOZ =
            ch0
                { chRandom = crO
                , chExtensions =
                    ExtensionRaw EID_EncryptedClientHello echOZ : chExtsOTail
                }
        aad = encodeHandshake' $ ClientHello chOZ
    bsO <- func aad bsI'
    let outer =
            ECHClientHelloOuter
                { echCipherSuite = (kdfid, aeadid)
                , echConfigId = cnfConfigId conf
                , echEnc = enc
                , echPayload = bsO
                }
        echO = extensionEncode outer
        chO =
            chOZ
                { chExtensions =
                    ExtensionRaw EID_EncryptedClientHello echO : chExtsOTail
                }
    return chO
  where
    hpkeHandler :: HPKEError -> IO ClientHello
    -- Never send the inner ClientHello as is: it has the real server name.
    hpkeHandler e = throwCore $ Error_Misc $ "Encrypted Client Hello: " ++ show e

dupCompExts
    :: HostName
    -> Maybe ExtensionRaw
    -> [ExtensionRaw]
    -> ([ExtensionRaw], [ExtensionRaw]) -- Outer, inner
dupCompExts host mpskExt chExts = step1 chExts
  where
    step1 (echExtI@(ExtensionRaw EID_EncryptedClientHello _) : exts) =
        (echExtO : os, echExtI : is)
      where
        echExtO = ExtensionRaw EID_EncryptedClientHello ""
        (os, is) = step2 exts
    step1 _ = error "step1"
    step2 (sniExtI@(ExtensionRaw EID_ServerName _) : exts) =
        (sniExtO : os, sniExtI : is)
      where
        (os, is) = step3 exts id
    -- No server_name for an empty name: only the outer one names the
    -- public name.
    step2 exts = (sniExtO : os, is)
      where
        (os, is) = step3 exts id
    sniExtO = toExtensionRaw $ ServerName [ServerNameHostName host]
    step3 [] build = ([], [echOuterExt])
      where
        echOuterExt = toExtensionRaw $ EchOuterExtensions $ build []
    step3 [pskExtI@(ExtensionRaw EID_PreSharedKey _)] build =
        ([pskExtO], [echOuterExt, pskExtI])
      where
        echOuterExt = toExtensionRaw $ EchOuterExtensions $ build []
        pskExtO = fromJust mpskExt
    step3 (i@(ExtensionRaw eid _) : is) build = (i : os', is')
      where
        (os', is') = step3 is (build . (eid :))

getHPKE
    :: Context
    -> (KDF_ID, AEAD_ID, ECHConfig)
    -> IO (Maybe (AAD -> PlainText -> IO CipherText, EncodedPublicKey, Int))
getHPKE ctx (kdfid, aeadid, conf) = do
    nT <- maybe (E.throwIO $ Unsupported "AEAD") return $ nTag aeadid
    mfunc <- getTLS13HPKE ctx
    case mfunc of
        Nothing -> do
            let encodedConfig = encodeECHConfig conf
                info = "tls ech\x00" <> encodedConfig
            (pkSm, ctxS) <- setupBaseS kemid kdfid aeadid Nothing Nothing mpkR info
            let func = seal ctxS
            setTLS13HPKE ctx func 0
            return $ Just (func, pkSm, nT)
        Just (func, _) -> return $ Just (func, EncodedPublicKey "", nT)
  where
    mpkR = cnfEncodedPublicKey conf
    kemid = cnfKemId conf

----------------------------------------------------------------

lookupECHConfigList
    :: [(KEM_ID, KDF_ID, AEAD_ID)]
    -> ECHConfigList
    -> Maybe (KDF_ID, AEAD_ID, ECHConfig)
lookupECHConfigList [] _ = Nothing
lookupECHConfigList ((kemid, kdfid, aeadid) : xs) cnfs =
    case find (\cnf -> cnfKemId cnf == kemid) cnfs of
        Nothing -> lookupECHConfigList xs cnfs
        Just cnf
            | (kdfid, aeadid) `elem` cnfCipherSuite cnf ->
                Just (kdfid, aeadid, cnf)
            | otherwise -> lookupECHConfigList xs cnfs

cnfKemId :: ECHConfig -> KEM_ID
cnfKemId ECHConfig{..} = KEM_ID $ kem_id $ key_config contents

cnfCipherSuite :: ECHConfig -> [(KDF_ID, AEAD_ID)]
cnfCipherSuite ECHConfig{..} = map conv $ cipher_suites $ key_config contents
  where
    conv HpkeSymmetricCipherSuite{..} = (KDF_ID kdf_id, AEAD_ID aead_id)

cnfEncodedPublicKey :: ECHConfig -> EncodedPublicKey
cnfEncodedPublicKey ECHConfig{..} = EncodedPublicKey pk
  where
    EncodedServerPublicKey pk = public_key $ key_config contents

cnfPublicName :: ECHConfig -> HostName
cnfPublicName ECHConfig{..} = public_name contents

cnfConfigId :: ECHConfig -> ConfigId
cnfConfigId ECHConfig{..} = config_id $ key_config contents

----------------------------------------------------------------

-- Pretending X25519 is used because it is the de-facto and
-- its public key is easily created.
greasingEchExt :: IO ExtensionRaw
greasingEchExt = do
    cid <- getStdRandom genWord8
    enc <- getStdRandom $ uniformByteString 32
    n <- getStdRandom $ randomR (4, 6)
    payload <- getStdRandom $ uniformByteString (n * 32 + 16)
    let outer =
            ECHClientHelloOuter
                { echCipherSuite = (HKDF_SHA256, AES_128_GCM)
                , echConfigId = cid
                , echEnc = EncodedPublicKey enc
                , echPayload = payload
                }
    return $ toExtensionRaw outer

#if !MIN_VERSION_random(1,3,0)
uniformByteString :: RandomGen g => Int -> g -> (ByteString, g)
uniformByteString l g0 = (bs, g2)
  where
    (g1, g2) = split g0
    bs = unsafeCreate l $ go 0 g1
    go n g ptr
        | n == l = return ()
        | otherwise = do
            let (w, g') = genWord8 g
            poke ptr w
            go (n + 1) g' (plusPtr ptr 1)
#endif
