{-# LANGUAGE CPP #-}
{-# LANGUAGE ScopedTypeVariables #-}
-- Disable this warning so we can still test deprecated functionality.
{-# OPTIONS_GHC -fno-warn-warnings-deprecations #-}

module Common (
    printDHParams,
    printGroups,
    readNumber,
    readDHParams,
    readGroups,
    getCertificateStore,
    getLogger,
    namedGroups,
    getInfo,
    printHandshakeInfo,
    showBytesHex,
    deadline,
    tryExpected,
    reportingIOErrors,
) where

import Control.Concurrent.STM
import qualified Control.Exception as E

import qualified Data.ByteString.Base16 as B16
import qualified Data.ByteString.Char8 as C8
import Data.Char (isDigit)
import Data.X509.CertificateStore
import Network.TLS hiding (HostName)
import Network.TLS.Extra.FFDHE
import System.Environment (getProgName)
import System.Exit
import System.IO
import System.X509

import Imports

namedDHParams :: [(String, DHParams)]
namedDHParams =
    [ ("ffdhe2048", ffdhe2048)
    , ("ffdhe3072", ffdhe3072)
    , ("ffdhe4096", ffdhe4096)
    , ("ffdhe6144", ffdhe6144)
    , ("ffdhe8192", ffdhe8192)
    ]

{- FOURMOLU_DISABLE -}
namedGroups :: [(String, Group)]
namedGroups =
    [ ("ffdhe2048",      FFDHE2048)
    , ("ffdhe3072",      FFDHE3072)
    , ("ffdhe4096",      FFDHE4096)
    , ("ffdhe6144",      FFDHE6144)
    , ("ffdhe8192",      FFDHE8192)
    , ("p256",           P256)
    , ("p384",           P384)
    , ("p521",           P521)
    , ("x25519",         X25519)
    , ("x448",           X448)
    , ("mlkem512",       MLKEM512)
    , ("mlkem768",       MLKEM768)
    , ("mlkem1024",      MLKEM1024)
    , ("x25519mlkem768", X25519MLKEM768)
    , ("p256mlkem768",   P256MLKEM768)
    , ("p384mlkem1024",  P384MLKEM1024)
    ]
{- FOURMOLU_ENABLE -}

readNumber :: (Num a, Read a) => String -> Maybe a
readNumber s
    | all isDigit s = Just $ read s
    | otherwise = Nothing

readDHParams :: String -> IO (Maybe DHParams)
readDHParams s =
    case lookup s namedDHParams of
        Nothing -> (Just . read) `fmap` readFile s
        mparams -> return mparams

readGroups :: String -> [Group]
readGroups s = fromMaybe [] $ traverse (`lookup` namedGroups) (split ',' s)

printDHParams :: IO ()
printDHParams = do
    putStrLn "DH Parameters"
    putStrLn "====================================="
    forM_ namedDHParams $ \(name, _) -> putStrLn name
    putStrLn "(or /path/to/dhparams)"

printGroups :: IO ()
printGroups = do
    putStrLn "Groups"
    putStrLn "====================================="
    forM_ namedGroups $ \(name, _) -> putStrLn name

split :: Char -> String -> [String]
split _ "" = []
split c s = case break (c ==) s of
    ("", _ : rs) -> split c rs
    (s', "") -> [s']
    (s', _ : rs) -> s' : split c rs

getCertificateStore :: [FilePath] -> IO CertificateStore
getCertificateStore [] = getSystemCertificateStore
getCertificateStore paths = foldM readPathAppend mempty paths
  where
    readPathAppend acc path = do
        mstore <- readCertificateStore path
        case mstore of
            Nothing -> error ("invalid certificate store: " ++ path)
            Just st -> return $! mappend st acc

getLogger :: Maybe FilePath -> (String -> IO ())
getLogger Nothing = \_ -> return ()
getLogger (Just file) = \msg -> appendFile file (msg ++ "\n")

getInfo :: Context -> IO Information
getInfo ctx = do
    minfo <- contextGetInformation ctx
    case minfo of
        Nothing -> do
            putStrLn "Error: information cannot be obtained"
            exitFailure
        Just info -> return info

printHandshakeInfo :: Information -> IO ()
printHandshakeInfo i = do
    putStrLn $ "Version: " ++ show (infoVersion i)
    putStrLn $ "Cipher: " ++ show (infoCipher i)
    putStrLn $ "Compression: " ++ show (infoCompression i)
    putStrLn $ "Groups: " ++ maybe "(none)" show (infoSupportedGroup i)
    when (infoVersion i < TLS13) $ do
        putStrLn $ "Extended master secret: " ++ show (infoExtendedMainSecret i)
        putStrLn $ "Resumption: " ++ show (infoTLS12Resumption i)
    when (infoVersion i == TLS13) $ do
        putStrLn $ "Handshake mode: " ++ show (fromJust (infoTLS13HandshakeMode i))
        putStrLn $ "Early data accepted: " ++ show (infoIsEarlyDataAccepted i)
        putStrLn $ "Encrypted client hello accepted: " ++ show (infoIsECHAccepted i)

showBytesHex :: ByteString -> String
showBytesHex bs = C8.unpack $ B16.encode bs

-- | A give-up which fires once the seconds given have passed; with zero
-- or less, it never fires.
deadline :: Int -> IO (STM ())
deadline n
    | n <= 0 = return retry
    | otherwise = do
        -- capped at 'maxBound' microseconds rather than wrapping around
        tv <- registerDelay $ min (maxBound `div` 1000000) n * 1000000
        return $ readTVar tv >>= check

-- | Catching only the errors a TLS connection is expected to end with.
tryExpected :: IO a -> IO (Either String a)
tryExpected action =
    (Right <$> action)
        `E.catches` [ E.Handler $ \(e :: TLSException) -> return $ Left $ show e
                    , E.Handler $ \(e :: E.IOException) -> return $ Left $ show e
                    ]

-- | Reporting an 'E.IOException' (a refused connection, a port in use)
--   in one line, without a backtrace, and exiting with 1.  So does the
--   second Ctrl-C on Windows, thrown by "Signal" as 'E.UserInterrupt'.
reportingIOErrors :: IO a -> IO a
reportingIOErrors = E.handleJust interrupt (\_ -> exitWith $ ExitFailure 1) . E.handle report
  where
    interrupt e = if e == E.UserInterrupt then Just () else Nothing
    report e = do
        name <- getProgName
        hPutStrLn stderr $ name ++ ": " ++ show (e :: E.IOException)
        exitWith $ ExitFailure 1
