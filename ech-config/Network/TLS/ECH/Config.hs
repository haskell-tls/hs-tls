{-# LANGUAGE RecordWildCards #-}

-- | Types for Configuration of Encrypted Client Hello.
module Network.TLS.ECH.Config (
    -- * Types
    ECHConfigList,
    ECHConfig (..),
    ECHConfigContents (..),
    HpkeKeyConfig (..),
    ConfigId,
    EncodedServerPublicKey (..),
    HpkeSymmetricCipherSuite (..),
    ECHConfigExtensionType,
    ECHConfigExtension (..),

    -- * ECH configuration list
    decodeECHConfigList,
    encodeECHConfigList,
    loadECHConfigList,
    loadECHSecretKeys,

    -- * ECH configuration
    decodeECHConfig,
    encodeECHConfig,
    isUsableECHConfig,

    -- * Low level
    getECHConfigList,
    putECHConfigList,
    sizeOfECHConfigList,
    getECHConfig,
    putECHConfig,
    sizeOfECHConfig,
) where

import qualified Control.Exception as E
import Control.Monad (join, unless, when)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Base16 as B16
import qualified Data.ByteString.Char8 as C8
import Data.Bits (testBit)
import Data.Char (isAsciiLower, isAsciiUpper, isDigit, isHexDigit)
import Data.List (sort)
import Data.Maybe (catMaybes)
import Data.Word
import Network.ByteOrder
import System.FilePath (takeFileName)
import System.IO.Unsafe (unsafePerformIO)
import Text.Printf (printf)

----------------------------------------------------------------

class SizeOf a where
    sizeof :: a -> Int

----------------------------------------------------------------

-- | Type for cipher suite.
data HpkeSymmetricCipherSuite = HpkeSymmetricCipherSuite
    { kdf_id :: Word16
    , aead_id :: Word16
    }
    deriving (Eq, Ord)

instance SizeOf HpkeSymmetricCipherSuite where
    sizeof _ = 4

instance Show HpkeSymmetricCipherSuite where
    show HpkeSymmetricCipherSuite{..} = "(" ++ showKDF_ID kdf_id ++ "," ++ showAEAD_ID aead_id ++ ")"
      where
        showKDF_ID 0x0000 = "KDF-Reserved"
        showKDF_ID 0x0001 = "HKDF-SHA256"
        showKDF_ID 0x0002 = "HKDF-SHA384"
        showKDF_ID 0x0003 = "HKDF-SHA512"
        showKDF_ID x = "KDF_ID " ++ printf "0x%04x" x
        showAEAD_ID 0x0000 = "AEAD_Reserved"
        showAEAD_ID 0x0001 = "AES-128-GCM"
        showAEAD_ID 0x0002 = "AES-256-GCM"
        showAEAD_ID 0x0003 = "ChaCha20Poly1305"
        showAEAD_ID 0xFFFF = "Export-only"
        showAEAD_ID x = "AEAD_ID " ++ printf "0x%04x" x

getHpkeSymmetricCipherSuite :: ReadBuffer -> IO HpkeSymmetricCipherSuite
getHpkeSymmetricCipherSuite rbuf =
    HpkeSymmetricCipherSuite <$> read16 rbuf <*> read16 rbuf

putHpkeSymmetricCipherSuite :: WriteBuffer -> HpkeSymmetricCipherSuite -> IO ()
putHpkeSymmetricCipherSuite wbuf HpkeSymmetricCipherSuite{..} = do
    write16 wbuf kdf_id
    write16 wbuf aead_id

----------------------------------------------------------------

-- | Encoded public key.
newtype EncodedServerPublicKey = EncodedServerPublicKey ByteString
    deriving (Eq, Ord)

instance Show EncodedServerPublicKey where
    show (EncodedServerPublicKey bs) = "\"" ++ C8.unpack (B16.encode bs) ++ "\""

instance SizeOf EncodedServerPublicKey where
    sizeof (EncodedServerPublicKey bs) = 2 + BS.length bs

-- | Configuration identifier.
type ConfigId = Word8

-- | Key configuration.
data HpkeKeyConfig = HpkeKeyConfig
    { config_id :: ConfigId
    , kem_id :: Word16
    , public_key :: EncodedServerPublicKey
    , cipher_suites :: [HpkeSymmetricCipherSuite]
    }
    deriving (Eq, Ord)

instance SizeOf HpkeKeyConfig where
    sizeof HpkeKeyConfig{..} = 5 + sizeof public_key + sum (map sizeof cipher_suites)

instance Show HpkeKeyConfig where
    show HpkeKeyConfig{..} =
        "("
            ++ show config_id
            ++ ", "
            ++ showKEM_ID kem_id
            ++ ", "
            ++ show public_key
            ++ ", "
            ++ show cipher_suites
            ++ ")"
      where
        showKEM_ID 0x0000 = "KEM_Reserved"
        showKEM_ID 0x0010 = "DHKEM(P-256, HKDF-SHA256)"
        showKEM_ID 0x0011 = "DHKEM(P-384, HKDF-SHA384)"
        showKEM_ID 0x0012 = "DHKEM(P-521, HKDF-SHA512)"
        showKEM_ID 0x0020 = "DHKEM(X25519, HKDF-SHA256)"
        showKEM_ID 0x0021 = "DHKEM(X448, HKDF-SHA512)"
        showKEM_ID x = "KEM_ID " ++ printf "0x%04x" x

getHpkeKeyConfig :: ReadBuffer -> IO HpkeKeyConfig
getHpkeKeyConfig rbuf = do
    cfid <- read8 rbuf
    kid <- read16 rbuf
    pk <- getOpaque16 rbuf
    cs <- getList16 rbuf getHpkeSymmetricCipherSuite
    when (BS.null pk) $ fail "empty public_key"
    when (null cs) $ fail "empty cipher_suites"
    return $ HpkeKeyConfig cfid kid (EncodedServerPublicKey pk) cs

putHpkeKeyConfig :: WriteBuffer -> HpkeKeyConfig -> IO ()
putHpkeKeyConfig wbuf HpkeKeyConfig{..} = do
    write8 wbuf config_id
    write16 wbuf kem_id
    let EncodedServerPublicKey pk = public_key
    putOpaque16 wbuf pk
    putList16 wbuf putHpkeSymmetricCipherSuite cipher_suites

----------------------------------------------------------------

-- | Extension type.
type ECHConfigExtensionType = Word16

-- | Raw extension.
data ECHConfigExtension = ECHConfigExtension
    { ece_type :: ECHConfigExtensionType
    , ece_data :: ByteString
    }
    deriving (Eq, Ord, Show)

instance SizeOf ECHConfigExtension where
    sizeof ECHConfigExtension{..} = 4 + BS.length ece_data

getECHConfigExtension :: ReadBuffer -> IO ECHConfigExtension
getECHConfigExtension rbuf = do
    typ <- read16 rbuf
    ext <- getOpaque16 rbuf
    return $ ECHConfigExtension typ ext

putECHConfigExtension :: WriteBuffer -> ECHConfigExtension -> IO ()
putECHConfigExtension wbuf ECHConfigExtension{..} = do
    write16 wbuf ece_type
    putOpaque16 wbuf ece_data

----------------------------------------------------------------

-- | Contents of 'ECHConfig'.
data ECHConfigContents = ECHConfigContents
    { key_config :: HpkeKeyConfig
    , maximum_name_length :: Word8
    -- ^ The longest name of the backend servers. 0 if unknown.
    , public_name :: String
    -- ^ The DNS name of the client-facing server, 1 to 255 bytes.
    , extensions :: [ECHConfigExtension]
    }
    deriving (Eq, Ord)

instance Show ECHConfigContents where
    show ECHConfigContents{..} =
        init (show key_config)
            ++ ", "
            ++ show maximum_name_length
            ++ ", "
            ++ show public_name
            ++ ", "
            ++ show extensions
            ++ ")"

instance SizeOf ECHConfigContents where
    sizeof ECHConfigContents{..} =
        sizeof key_config
            + 4
            + BS.length (C8.pack public_name)
            + sum (map sizeof extensions)

getECHConfigContents :: ReadBuffer -> IO ECHConfigContents
getECHConfigContents rbuf = do
    kcf <- getHpkeKeyConfig rbuf
    mnl <- read8 rbuf
    pn <- C8.unpack <$> getOpaque8 rbuf
    exts <- getList16 rbuf getECHConfigExtension
    when (null pn) $ fail "empty public_name"
    let types = sort $ map ece_type exts
    when (or $ zipWith (==) types $ drop 1 types) $ fail "duplicate extension"
    return $ ECHConfigContents kcf mnl pn exts

putECHConfigContents :: WriteBuffer -> ECHConfigContents -> IO ()
putECHConfigContents wbuf ECHConfigContents{..} = do
    putHpkeKeyConfig wbuf key_config
    write8 wbuf maximum_name_length
    when (any (> '\xff') public_name) $ fail "public_name has a non-8-bit character"
    putOpaque8 wbuf $ C8.pack public_name
    putList16 wbuf putECHConfigExtension extensions

----------------------------------------------------------------

-- | Type for configuration of encrypted client hello.
newtype ECHConfig = ECHConfig
    { contents :: ECHConfigContents
    }
    deriving (Eq, Ord)

instance SizeOf ECHConfig where
    sizeof ECHConfig{..} = 4 + sizeof contents

instance Show ECHConfig where
    show ECHConfig{..} = show contents

getECHConfig :: ReadBuffer -> IO ECHConfig
getECHConfig rbuf =
    getECHConfig' rbuf >>= maybe (fail "unknown ECHConfig version") return

-- The contents fill the length exactly.  One of an unknown version is
-- skipped by its length and gives Nothing.  Malformed contents throw.
getECHConfig' :: ReadBuffer -> IO (Maybe ECHConfig)
getECHConfig' rbuf = join $ getECHConfigBody rbuf

-- Reads the version and the body.  The inner action parses the body.
getECHConfigBody :: ReadBuffer -> IO (IO (Maybe ECHConfig))
getECHConfigBody rbuf = do
    ver <- read16 rbuf
    body <- getOpaque16 rbuf
    return $
        if ver /= 0xfe0d
            then return Nothing
            else Just . ECHConfig <$> withReadBuffer body (whole getECHConfigContents)

putECHConfig :: WriteBuffer -> ECHConfig -> IO ()
putECHConfig wbuf ECHConfig{..} = do
    write16 wbuf 0xfe0d
    withLength16 wbuf $ putECHConfigContents wbuf contents

sizeOfECHConfig :: ECHConfig -> Int
sizeOfECHConfig = sizeof

-- | Encoder for 'ECHConfig'.
--   An exception is thrown if a field is too long for its length
--   or 'public_name' has a character over 0xff.
encodeECHConfig :: ECHConfig -> ByteString
encodeECHConfig cnf = unsafePerformIO $ withWriteBuffer siz $ \wbuf -> putECHConfig wbuf cnf
  where
    siz = sizeOfECHConfig cnf

-- | Decoder for 'ECHConfig'.
decodeECHConfig :: ByteString -> Maybe ECHConfig
decodeECHConfig bs =
    unsafePerformIO $ parseMaybe $ withReadBuffer bs $ whole getECHConfig

-- | Checking if a client can use this 'ECHConfig' (RFC 9849).
--   This is 'False' if it has a mandatory extension, none of which is
--   supported, or if 'public_name' is not a valid host name or
--   looks like an IPv4 address.
--
--   @since 0.0.3
isUsableECHConfig :: ECHConfig -> Bool
isUsableECHConfig ECHConfig{..} =
    not (any mandatory $ extensions contents)
        && isValidPublicName (public_name contents)
  where
    mandatory ext = ece_type ext `testBit` 15

-- RFC 9849 Section 6.1.7
isValidPublicName :: String -> Bool
isValidPublicName name = all isLDH labels && not (isNumeric $ last labels)
  where
    labels = splitDot name
    splitDot xs = case break (== '.') xs of
        (l, _ : rest) -> l : splitDot rest
        (l, []) -> [l]
    isLDH l =
        not (null l)
            && length l <= 63
            && all (\c -> isAsciiLower c || isAsciiUpper c || isDigit c || c == '-') l
            && take 1 l /= "-"
            && last l /= '-'
    isNumeric ('0' : x : hex) | x `elem` "xX" = all isHexDigit hex
    isNumeric l = all isDigit l

----------------------------------------------------------------

-- | A list of 'ECHConfig'.
type ECHConfigList = [ECHConfig]

-- | ECHConfigs of unknown versions (RFC 9849 Section 4) and those
--   with malformed contents are ignored.
getECHConfigList :: ReadBuffer -> IO [ECHConfig]
getECHConfigList rbuf = do
    configs <- getList16 rbuf $ \rb -> do
        parse <- getECHConfigBody rb
        join <$> parseMaybe parse
    when (null configs) $ fail "empty ECHConfigList"
    return $ catMaybes configs

putECHConfigList :: WriteBuffer -> [ECHConfig] -> IO ()
putECHConfigList wbuf configs =
    putList16 wbuf putECHConfig configs

sizeOfECHConfigList :: [ECHConfig] -> Int
sizeOfECHConfigList configs = sum (map sizeOfECHConfig configs) + 2

-- | Encoder for 'ECHConfigList'.
--   An exception is thrown as 'encodeECHConfig' does.
encodeECHConfigList :: [ECHConfig] -> ByteString
encodeECHConfigList configs = unsafePerformIO $ withWriteBuffer siz $ \wbuf ->
    putECHConfigList wbuf configs
  where
    siz = sizeOfECHConfigList configs

-- | Decoder for 'ECHConfigList'.
--   ECHConfigs of unknown versions and those with malformed contents
--   are ignored.
decodeECHConfigList :: ByteString -> Maybe [ECHConfig]
decodeECHConfigList bs =
    unsafePerformIO $ parseMaybe $ withReadBuffer bs $ whole getECHConfigList

-- | Loading the wire format of 'ECHConfigList' and
--   decode it into 'ECHConfigList'.
--   'E.IOException' is thrown if the file is broken.
loadECHConfigList :: FilePath -> IO [ECHConfig]
loadECHConfigList file = do
    bs <- C8.readFile file
    maybe (fail $ file ++ ": broken ECHConfigList") return $ decodeECHConfigList bs

-- | Loading secret keys stored in files whose names start with
-- a configuration identifier, 0 to 255, followed by a dot.
-- 'E.IOException' is thrown for other names.
--
-- > loadECHSecretKeys ["0.raw", "1.raw"]
loadECHSecretKeys :: [FilePath] -> IO [(ConfigId, ByteString)]
loadECHSecretKeys files = mapM loadECHSecretKey files
  where
    loadECHSecretKey file = do
        key <- case span isDigit $ takeFileName file of
            (num@(_ : _), rest)
                | take 1 rest `elem` ["", "."]
                , let n = read num :: Integer
                , n <= 255 ->
                    return $ fromIntegral n
            _ -> fail $ file ++ ": the file name must be <0-255>.<ext>"
        val <- C8.readFile file
        return (key, val)

----------------------------------------------------------------

-- Only the exceptions of the parsers.  Asynchronous ones go through.
parseMaybe :: IO a -> IO (Maybe a)
parseMaybe parser =
    (Just <$> parser) `E.catches` [E.Handler overrun, E.Handler failed]
  where
    overrun :: BufferOverrun -> IO (Maybe a)
    overrun _ = return Nothing
    failed :: E.IOException -> IO (Maybe a)
    failed _ = return Nothing

getOpaque8 :: ReadBuffer -> IO ByteString
getOpaque8 rbuf = do
    len <- fromIntegral <$> read8 rbuf
    extractByteString rbuf len

putOpaque8 :: WriteBuffer -> ByteString -> IO ()
putOpaque8 wbuf x = do
    putLength8 wbuf $ BS.length x
    copyByteString wbuf x

getOpaque16 :: ReadBuffer -> IO ByteString
getOpaque16 rbuf = do
    len <- fromIntegral <$> read16 rbuf
    extractByteString rbuf len

putOpaque16 :: WriteBuffer -> ByteString -> IO ()
putOpaque16 wbuf x = do
    putLength16 wbuf $ BS.length x
    copyByteString wbuf x

putLength8 :: WriteBuffer -> Int -> IO ()
putLength8 wbuf len = do
    when (len > 0xff) $ fail "too long for an 8-bit length"
    write8 wbuf $ fromIntegral len

putLength16 :: WriteBuffer -> Int -> IO ()
putLength16 wbuf len = do
    when (len > 0xffff) $ fail "too long for a 16-bit length"
    write16 wbuf $ fromIntegral len

getList16 :: ReadBuffer -> (ReadBuffer -> IO a) -> IO [a]
getList16 rbuf parer = do
    len <- fromIntegral <$> read16 rbuf
    cur <- position rbuf
    let lim = cur + len
    loop lim id
  where
    loop lim build = do
        cur <- position rbuf
        if cur < lim
            then do
                x <- parer rbuf
                loop lim (build . (x :))
            else do
                -- The last element must not run past the list.
                when (cur > lim) $ fail "list overrun"
                return $ build []

-- Fails unless the parser consumes the whole buffer.
whole :: (ReadBuffer -> IO a) -> ReadBuffer -> IO a
whole parser rbuf = do
    x <- parser rbuf
    r <- remainingSize rbuf
    unless (r == 0) $ fail "trailing data"
    return x

withLength16 :: WriteBuffer -> IO () -> IO ()
withLength16 wbuf builder = do
    lenpos <- position wbuf
    write16 wbuf 0
    old <- position wbuf
    builder
    new <- position wbuf
    let len = new - old
    ff wbuf (lenpos - new)
    putLength16 wbuf len
    ff wbuf len

putList16 :: WriteBuffer -> (WriteBuffer -> a -> IO ()) -> [a] -> IO ()
putList16 wbuf builder xxs =
    withLength16 wbuf $ loop xxs
  where
    loop [] = return ()
    loop (x : xs) = do
        builder wbuf x
        loop xs
