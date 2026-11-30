-- | The implementation of "Network.TLS.SessionManager", exposed for
-- testing.  This module may change without notice.
module Network.TLS.SessionManager.Internal where

import Data.ByteArray (convert)
import Data.ByteString (ByteString)
import Data.ByteString.Short (ShortByteString)
import qualified Data.ByteString.Short as SBS
import Data.OrdPSQ (OrdPSQ)
import qualified Data.OrdPSQ as Q
import Network.TLS
import qualified Network.TLS.Internal as I
import qualified System.Clock as C

import Network.TLS.SessionManager.Expiring

import Network.TLS.Imports

----------------------------------------------------------------

-- | Configuration for session managers.
--
-- @since 0.0.0.0
data Config = Config
    { ticketLifetime :: Int
    -- ^ Ticket lifetime in seconds.  It should match 'serverTicketLifetime'
    -- on a server.  A TLS 1.3 session is kept no longer than the lifetime of
    -- its ticket.
    , pruningDelay :: Int
    -- ^ The least interval in seconds between prunings by the timer.
    -- Sessions are also pruned whenever the manager is used.
    , dbMaxSize :: Int
    -- ^ The limit size of session data entries.
    }

-- | ticketLifetime: 2 hours (7200 seconds), pruningDelay: 10 minutes (600 seconds), dbMaxSize: 1000 entries.
--
-- @since 0.0.0.0
defaultConfig :: Config
defaultConfig =
    Config
        { ticketLifetime = 7200
        , pruningDelay = 600
        , dbMaxSize = 1000
        }

----------------------------------------------------------------

toKey :: ByteString -> SessionIDCopy
toKey = SBS.toShort

toValue :: SessionData -> SessionDataCopy
toValue sd =
    SessionDataCopy $
        sd
            { sessionSecret = convert $ sessionSecret sd
            , sessionALPN = convert <$> sessionALPN sd
            }

fromValue :: SessionDataCopy -> SessionData
fromValue (SessionDataCopy sd) =
    sd
        { sessionSecret = convert $ sessionSecret sd
        , sessionALPN = convert <$> sessionALPN sd
        }

----------------------------------------------------------------

type SessionIDCopy = ShortByteString
newtype SessionDataCopy = SessionDataCopy SessionData
    deriving (Show, Eq)

type Sec = Int64
type Sessions = Expiring SessionIDCopy SessionDataCopy

data Use = SingleUse | MultipleUse

----------------------------------------------------------------

-- | Creating an in-memory session manager.
--
-- @since 0.0.0.0
newSessionManager :: Config -> IO SessionManager
newSessionManager conf = do
    db <- newSessions conf
    let lifetime = fromIntegral $ ticketLifetime conf
        lim = dbMaxSize conf
    return $
        noSessionManager
            { sessionResume = resume db MultipleUse
            , sessionResumeOnlyOnce = resume db SingleUse
            , sessionEstablish = \x y -> establish db lim lifetime x y >> return Nothing
            , sessionInvalidate = invalidate db
            , sessionUseTicket = False
            }

-- | Sessions expiring at seconds of the monotonic clock.
newSessions :: Config -> IO Sessions
newSessions conf =
    newExpiring
        (C.sec <$> C.getTime C.Monotonic)
        1000000
        (fromIntegral $ pruningDelay conf)

-- | Inserting a session, the one expiring first dropped for room.
-- Replacing a session makes no room for it.
insertLimited
    :: Int
    -> SessionIDCopy
    -> Sec
    -> v
    -> OrdPSQ SessionIDCopy Sec v
    -> OrdPSQ SessionIDCopy Sec v
insertLimited lim k p v q
    | lim <= 0 = Q.empty
    | Q.size q >= lim && not (Q.member k q) = case Q.minView q of
        Nothing -> Q.singleton k p v
        Just (_, _, _, q') -> insertLimited lim k p v q'
    | otherwise = Q.insert k p v q

----------------------------------------------------------------

establish :: Sessions -> Int -> Sec -> SessionID -> SessionData -> IO ()
establish db lim lifetime k sd =
    modifyExpiring db $ \now q -> (insertLimited lim (toKey k) (now + lifetime') sd' q, ())
  where
    sd' = toValue sd
    -- A TLS 1.3 ticket is not kept past the lifetime the server gave it.
    lifetime' = case sessionTicketInfo sd of
        Just tinfo -> min lifetime (fromIntegral (I.lifetime tinfo))
        Nothing -> lifetime

-- | Expired sessions are pruned first, so they are not resumed.  For
-- 0-RTT, the session is taken away, so it is resumed only once.
resume :: Sessions -> Use -> SessionID -> IO (Maybe SessionData)
resume db use k = fmap fromValue <$> modifyExpiring db lookupOrTake
  where
    k' = toKey k
    lookupOrTake _ q = case use of
        MultipleUse -> (q, snd <$> Q.lookup k' q)
        SingleUse -> case Q.deleteView k' q of
            Nothing -> (q, Nothing)
            Just (_, v, q') -> (q', Just v)

invalidate :: Sessions -> SessionID -> IO ()
invalidate db k = modifyExpiring db $ \_ q -> (Q.delete (toKey k) q, ())
