{-# LANGUAGE RecordWildCards #-}

-- | A manager for TLS 1.2/1.3 session ticket.
--
--   For TLS 1.3 0-RTT, a ticket is accepted at most once while a replay
--   of its ClientHello could still be fresh.
--
--   The secret keys are replaced by crypto-token every 'secretKeyInterval'.
--   The tickets used for 0-RTT are pruned on each use, and by a timer of
--   the RTS while any remains.
module Network.TLS.SessionTicket (
    newSessionTicketManager,
    newSessionTicketManager',
    Config,
    defaultConfig,
    ticketLifetime,
    secretKeyInterval,
) where

import qualified Crypto.Token as CT
import Data.Int (Int64)
import qualified Data.OrdPSQ as Q
import Network.TLS
import Network.TLS.Internal
import System.Clock

import Network.TLS.SessionManager.Expiring

-- | Configuration for session tickets.
--
-- @since 0.0.5
data Config = Config
    { ticketLifetime :: Int
    -- ^ Ticket lifetime in seconds.  It should match the lifetime the
    -- server announces, 'serverTicketLifetime'.  As the secret keys are
    -- replaced every 'secretKeyInterval', a ticket is accepted for up to
    -- one interval less.
    , secretKeyInterval :: Int
    -- ^ The interval to replace the secret key in seconds.
    }

-- | ticketLifetime: 2 hours (7200 seconds), secretKeyInterval: 30 minutes (1800 seconds)
--
-- @since 0.0.5
defaultConfig :: Config
defaultConfig =
    Config
        { ticketLifetime = 7200 -- 2 hours
        , secretKeyInterval = 1800 -- 30 minutes
        }

-- | Creating a session ticket manager.
--
-- @since 0.0.5
newSessionTicketManager :: Config -> IO SessionManager
newSessionTicketManager Config{..} =
    sessionTicketManager <$> CT.spawnTokenManager conf <*> newUsed
  where
    conf =
        CT.defaultConfig
            { CT.interval = secretKeyInterval
            , CT.tokenLifetime = ticketLifetime
            , CT.threadName = "TLS ticket manager"
            }

-- | 'newSessionTicketManager' with an action which stops replacing the
-- secret keys and forgets the ones made so far, so that the tickets
-- issued before are refused.
--
-- @since 0.0.9
newSessionTicketManager' :: Config -> IO (SessionManager, IO ())
newSessionTicketManager' Config{..} = do
    tokenmgr <- CT.spawnTokenManager conf
    used <- newUsed
    return (sessionTicketManager tokenmgr used, CT.killTokenManager tokenmgr)
  where
    conf =
        CT.defaultConfig
            { CT.interval = secretKeyInterval
            , CT.tokenLifetime = ticketLifetime
            , CT.threadName = "TLS ticket manager"
            }

-- | Tickets used for 0-RTT, with when they may be forgotten in
-- milliseconds of the wall clock.
type Used = Expiring Ticket ()

-- | Pruned by the timer at most every 10 seconds.
newUsed :: IO Used
newUsed = newExpiring milliseconds 1000 10000

sessionTicketManager :: CT.TokenManager -> Used -> SessionManager
sessionTicketManager ctmgr used =
    noSessionManager
        { sessionResume = resume ctmgr
        , sessionResumeOnlyOnce = resumeOnlyOnce ctmgr used
        , sessionEstablish = establish ctmgr
        , sessionInvalidate = \_ -> return ()
        , sessionUseTicket = True
        }

establish :: CT.TokenManager -> SessionID -> SessionData -> IO (Maybe Ticket)
-- No ticket for session data too long to encode.
establish ctmgr _ sd = traverse (CT.encryptToken ctmgr) (encodeSessionData sd)

resume :: CT.TokenManager -> Ticket -> IO (Maybe SessionData)
resume ctmgr ticket
    | isTicket ticket = do
        msdb <- CT.decryptToken ctmgr ticket
        return $ msdb >>= decodeSessionData
    | otherwise = return Nothing

-- A replay has the same age, so the same expected arrival time E, which is
-- within the tolerance of the first use.  The server accepts it only within
-- the tolerance of E, so the ticket is remembered for twice the tolerance.
resumeOnlyOnce :: CT.TokenManager -> Used -> Ticket -> IO (Maybe SessionData)
resumeOnlyOnce ctmgr used ticket = do
    msd <- resume ctmgr ticket
    case msd of
        Nothing -> return Nothing
        Just sd -> do
            -- Capped at 10 seconds as in the server, before it can wrap
            -- around as an Int64.
            let rtt = maybe 0 (fromIntegral . min 10000) $ sessionTicketInfo sd >>= estimatedRTT
                -- 'max 2000 rtt' as in the server, and a second of margin
                forget now = now + 2 * max 2000 rtt + 1000
            first <- modifyExpiring used $ \now q ->
                case Q.lookup ticket q of
                    Just _ -> (q, False)
                    Nothing -> (Q.insert ticket (forget now) () q, True)
            return $ if first then Just sd else Nothing

-- The wall clock, as the server checks freshness with it.  If it goes
-- back, the ticket is remembered longer, just as a replay stays fresh.
milliseconds :: IO Int64
milliseconds = do
    TimeSpec s ns <- getTime Realtime
    return $ s * 1000 + ns `div` 1000000
