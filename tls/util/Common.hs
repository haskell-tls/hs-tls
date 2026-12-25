{-# LANGUAGE ScopedTypeVariables #-}

module Common (
    groupsArg,
    getLogger,
    namedGroups,
    getInfo,
    printHandshakeInfo,
    deadline,
    tryExpected,
    tlsError,

    -- * Shared by every util program
    Opt,
    numArg,
    positiveArg,
    parseOpts,
    exitUsage,
    secondsToMicro,
    exitError,
    reportingErrors,
) where

import Control.Concurrent (newMVar, withMVar)
import Control.Concurrent.STM
import qualified Control.Exception as E
import Network.TLS hiding (HostName)
import System.Console.GetOpt
import System.Environment (getProgName)
import System.Exit
import System.IO (hPutStr, hPutStrLn, stderr)
import Text.Read (readMaybe)

import Imports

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

-- | An option of groups, named and comma-separated, refused if one is
-- unknown.
groupsArg :: ([Group] -> o -> o) -> String -> Opt o
groupsArg set str o = case traverse (`lookup` namedGroups) (split ',' str) of
    Just gs@(_ : _) -> Right $ set gs o
    _ -> Left $ "bad groups: " ++ str ++ "\n"

split :: Char -> String -> [String]
split _ "" = []
split c s = case break (c ==) s of
    ("", _ : rs) -> split c rs
    (s', "") -> [s']
    (s', _ : rs) -> s' : split c rs

-- | Logging keys to the file if given.  One at a time: a file being
-- written cannot be opened again.
getLogger :: Maybe FilePath -> IO (String -> IO ())
getLogger Nothing = return $ \_ -> return ()
getLogger (Just file) = do
    lock <- newMVar ()
    return $ \msg -> withMVar lock $ \_ -> appendFile file (msg ++ "\n")

getInfo :: Context -> IO Information
getInfo ctx = do
    minfo <- contextGetInformation ctx
    case minfo of
        Nothing -> exitError "information cannot be obtained"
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

-- | A give-up which fires once the seconds given have passed; with zero
-- or less, it never fires.
deadline :: Int -> IO (STM ())
deadline n
    | n <= 0 = return retry
    | otherwise = do
        tv <- registerDelay $ secondsToMicro n
        return $ readTVar tv >>= check

-- | Catching only the errors a TLS connection is expected to end with.
tryExpected :: IO a -> IO (Either String a)
tryExpected action =
    (Right <$> action)
        `E.catches` [ E.Handler $ \(e :: TLSException) -> return $ Left $ show e
                    , E.Handler $ \(e :: E.IOException) -> return $ Left $ show e
                    ]

-- | The selector of 'reportingErrors' for this package.
tlsError :: E.SomeException -> Maybe String
tlsError e = show <$> (E.fromException e :: Maybe TLSException)

-- | An option, which may refuse its argument.
type Opt o = o -> Either String o

-- | A numeric option, refused unless it reads as a non-negative number.
numArg :: (Read a, Ord a, Num a) => String -> (a -> o -> o) -> String -> Opt o
numArg name set str o = case readMaybe str of
    Just n | n >= 0 -> Right $ set n o
    _ -> Left $ "bad " ++ name ++ ": " ++ str ++ "\n"

-- | A numeric option, refused unless it reads as a positive number.
positiveArg
    :: (Read a, Ord a, Num a) => String -> (a -> o -> o) -> String -> Opt o
positiveArg name set str o = case readMaybe str of
    Just n | n > 0 -> Right $ set n o
    _ -> Left $ "bad " ++ name ++ ": " ++ str ++ "\n"

-- | Parsing the options, or showing the usage and exiting with 2.
parseOpts :: String -> [OptDescr (Opt o)] -> o -> [String] -> IO (o, [String])
parseOpts usage options def argv = case getOpt Permute options argv of
    (fs, n, []) ->
        either (exitUsage usage options) (\o -> return (o, n)) $ foldM (flip id) def fs
    (_, _, errs) -> exitUsage usage options $ concat errs

-- | Showing the message and the usage on stderr, and exiting with 2.
exitUsage :: String -> [OptDescr a] -> String -> IO b
exitUsage usage options msg = do
    hPutStr stderr msg
    hPutStr stderr $ usageInfo usage options
    exitWith $ ExitFailure 2

-- | Seconds in microseconds, clamped to what an 'Int' holds.
secondsToMicro :: Int -> Int
secondsToMicro s
    | s >= maxBound `div` 1000000 = maxBound
    | otherwise = s * 1000000

-- | Showing the message after the program name on stderr, and exiting
--   with 1.
exitError :: String -> IO b
exitError msg = do
    name <- getProgName
    hPutStrLn stderr $ name ++ ": " ++ msg
    exitWith $ ExitFailure 1

-- | Running the program, reporting an 'E.IOException', or an exception
--   which the selector gives a message for, in one line with 'exitError'.
--   The second Ctrl-C on Windows, thrown by "Signal" as
--   'E.UserInterrupt', exits with 130.  Other exceptions pass through.
reportingErrors :: (E.SomeException -> Maybe String) -> IO a -> IO a
reportingErrors select =
    E.handleJust interrupt (\_ -> exitWith $ ExitFailure 130)
        . E.handleJust reported exitError
  where
    interrupt e = if e == E.UserInterrupt then Just () else Nothing
    reported e = case E.fromException e of
        Just ioe -> Just $ show (ioe :: E.IOException)
        Nothing -> select e
