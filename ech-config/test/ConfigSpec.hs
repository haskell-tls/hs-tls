{-# LANGUAGE OverloadedStrings #-}

module ConfigSpec (spec) where

import qualified Control.Exception as E
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.List (nubBy)
import Data.Maybe (fromJust)
import Network.TLS.ECH.Config
import System.Directory
import System.IO
import Test.Hspec
import Test.QuickCheck

spec :: Spec
spec = do
    describe "encoder and decoder" $ do
        it "round-trips a config of Cloudflare" $ do
            (encodeECHConfig <$> decodeECHConfig cloudflare) `shouldBe` Just cloudflare
        it "round-trips lists" $
            property $
                forAll (resize 15 $ listOf1 genConfig) $ \cs ->
                    decodeECHConfigList (encodeECHConfigList cs) === Just cs
        it "ignores unknown versions and malformed contents" $ do
            let unknown = "\xfe\x0c\0\1x"
                malformed = "\xfe\x0d\0\2\0\0"
            decodeECHConfigList (list [unknown, malformed, cloudflare])
                `shouldBe` Just [config]
        it "refuses an empty list, trailing data and a truncated config" $ do
            decodeECHConfigList (list []) `shouldBe` Nothing
            decodeECHConfigList (list [cloudflare] <> "x") `shouldBe` Nothing
            decodeECHConfigList (list [cloudflare, BS.init cloudflare]) `shouldBe` Nothing
        it "refuses empty fields and duplicate extensions" $ do
            let refused c = decodeECHConfig (encodeECHConfig c) `shouldBe` Nothing
            refused $ onKey $ \k -> k{public_key = EncodedServerPublicKey ""}
            refused $ onKey $ \k -> k{cipher_suites = []}
            refused $ on $ \c -> c{public_name = ""}
            refused $ withExts [1, 2, 1]
        it "does not encode what does not fit" $ do
            let tooBig c = E.evaluate (encodeECHConfig c) `shouldThrow` anyIOException
            tooBig $ named $ replicate 256 'a'
            tooBig $ named "\x3042.example"
            tooBig $ onKey $ \k -> k{public_key = EncodedServerPublicKey $ BS.replicate 65536 1}

    describe "show" $ do
        it "shows unknown identifiers" $ do
            let suite = HpkeSymmetricCipherSuite 0x9 0xabcd
            show suite `shouldBe` "(KDF_ID 0x0009,AEAD_ID 0xabcd)"
            show (onKey $ \k -> k{kem_id = 0x647a}) `shouldContain` "KEM_ID 0x647a"
        it "escapes public_name" $
            show (named "a\ESC[2J") `shouldSatisfy` notElem '\ESC'

    describe "isUsableECHConfig" $ do
        it "refuses mandatory extensions" $ do
            withExts [0x7fff] `shouldSatisfy` isUsableECHConfig
            withExts [1, 0x8000] `shouldNotSatisfy` isUsableECHConfig
        it "accepts host names" $
            mapM_
                (\n -> named n `shouldSatisfy` isUsableECHConfig)
                ["example.com", "a", "1.2.3.a4", "xn--a-b.0y", replicate 63 'a' ++ ".jp"]
        it "refuses invalid host names and IPv4 addresses" $
            mapM_
                (\n -> named n `shouldNotSatisfy` isUsableECHConfig)
                [ ""
                , ".example.com"
                , "example.com."
                , "a..b"
                , "-a.com"
                , "a-.com"
                , "a_b.com"
                , "a b"
                , replicate 64 'a' ++ ".jp"
                , "127.0.0.1"
                , "a.0x"
                , "a.0X7f"
                ]

    describe "files" $ do
        it "loads a list and refuses a broken one" $ do
            withFileOf "x.raw" (list [cloudflare]) loadECHConfigList `shouldReturn` [config]
            withFileOf "x.raw" (list [cloudflare] <> "x") loadECHConfigList
                `shouldThrow` anyIOException
            withFileOf "x.raw" "" loadECHConfigList `shouldThrow` anyIOException
        it "takes the identifier from the name of a key file" $ do
            let load name = withFileOf name "k" $ \f -> loadECHSecretKeys [f]
            load "0.raw" `shouldReturn` [(0, "k")]
            load "255.key" `shouldReturn` [(255, "k")]
            mapM_
                (\n -> load n `shouldThrow` anyIOException)
                ["256.raw", "300.raw", "12ab.raw", "foo.raw"]

-- | A file of this name in a new directory.
withFileOf :: FilePath -> ByteString -> (FilePath -> IO a) -> IO a
withFileOf name bs = E.bracket create (removeDirectoryRecursive . fst) . (. snd)
  where
    create = do
        tmp <- getTemporaryDirectory
        (dir, h) <- openTempFile tmp "ech-config"
        hClose h
        removeFile dir
        createDirectory dir
        let file = dir ++ "/" ++ name
        BS.writeFile file bs
        return (dir, file)

list :: [ByteString] -> ByteString
list bss = BS.pack [fromIntegral (n `div` 256), fromIntegral n] <> body
  where
    body = BS.concat bss
    n = BS.length body

on :: (ECHConfigContents -> ECHConfigContents) -> ECHConfig
on f = ECHConfig $ f $ contents config

onKey :: (HpkeKeyConfig -> HpkeKeyConfig) -> ECHConfig
onKey f = on $ \c -> c{key_config = f $ key_config c}

named :: String -> ECHConfig
named n = on $ \c -> c{public_name = n}

withExts :: [ECHConfigExtensionType] -> ECHConfig
withExts ts = on $ \c -> c{extensions = [ECHConfigExtension t "x" | t <- ts]}

config :: ECHConfig
config = fromJust $ decodeECHConfig cloudflare

genConfig :: Gen ECHConfig
genConfig = do
    key <-
        HpkeKeyConfig
            <$> arbitrary
            <*> arbitrary
            <*> (EncodedServerPublicKey . BS.pack <$> listOf1 arbitrary)
            <*> listOf1 (HpkeSymmetricCipherSuite <$> arbitrary <*> arbitrary)
    len <- choose (1, 255)
    name <- vectorOf len $ choose ('\0', '\xff')
    exts <- listOf $ ECHConfigExtension <$> arbitrary <*> (BS.pack <$> arbitrary)
    maxLen <- arbitrary
    let uniq = nubBy (\a b -> ece_type a == ece_type b) exts
    return $ ECHConfig $ ECHConfigContents key maxLen name uniq

-- DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM, cloudflare-ech.com
cloudflare :: ByteString
cloudflare =
    "\xfe\x0d\x00\x41\x18\x00\x20\x00\x20\xd5\xa7\xcb\x30\xa0\xcf\x84\x45\x48\xa3\x3b\xdc\xde\xbf\xe9\xbc\xf1\xef\x67\x91\x27\x04\xbf\x9d\xca\xb0\x26\xd8\xf2\x92\xcb\x15\x00\x04\x00\x01\x00\x01\x00\x12\x63\x6c\x6f\x75\x64\x66\x6c\x61\x72\x65\x2d\x65\x63\x68\x2e\x63\x6f\x6d\x00\x00"
