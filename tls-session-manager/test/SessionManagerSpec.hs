{-# LANGUAGE OverloadedStrings #-}

module SessionManagerSpec where

import Control.Concurrent (threadDelay)
import Data.Int (Int64)
import Data.Maybe (isJust, isNothing)
import qualified Data.OrdPSQ as Q
import GHC.Clock (getMonotonicTimeNSec)
import Network.TLS
import Network.TLS.Internal (Second, TLS13TicketInfo (..))
import Network.TLS.SessionManager
import Network.TLS.SessionManager.Expiring
import Network.TLS.SessionTicket (newSessionTicketManager')
import qualified Network.TLS.SessionTicket as SessionTicket
import Test.Hspec

spec :: Spec
spec = do
    describe "newSessionManager" $ do
        it "keeps a TLS 1.3 session no longer than its ticket lifetime" $ do
            mgr <- newSessionManager defaultConfig
            _ <- sessionEstablish mgr "short" $ sessionData (Just 1)
            _ <- sessionEstablish mgr "none" $ sessionData Nothing
            threadDelay 2000000
            sessionResume mgr "short" >>= (`shouldSatisfy` isNothing)
            sessionResume mgr "none" >>= (`shouldSatisfy` isJust)
        it "does not resume an expired session" $ do
            mgr <- newSessionManager defaultConfig{ticketLifetime = 1}
            _ <- sessionEstablish mgr "expired" $ sessionData Nothing
            threadDelay 2000000
            sessionResume mgr "expired" >>= (`shouldSatisfy` isNothing)
        it "keeps the other session when a key is added again at the limit" $ do
            mgr <- newSessionManager defaultConfig{dbMaxSize = 2}
            -- "a" comes first both by expiry and by key, so it would be the
            -- one dropped for room
            _ <- sessionEstablish mgr "a" $ sessionData (Just 1800)
            _ <- sessionEstablish mgr "b" $ sessionData (Just 3600)
            _ <- sessionEstablish mgr "b" $ sessionData (Just 3600)
            sessionResume mgr "a" >>= (`shouldSatisfy` isJust)
        it "does not resume an invalidated session" $ do
            mgr <- newSessionManager defaultConfig
            _ <- sessionEstablish mgr "a" $ sessionData Nothing
            sessionInvalidate mgr "a"
            sessionResume mgr "a" >>= (`shouldSatisfy` isNothing)
        it "resumes a session only once for 0-RTT" $ do
            mgr <- newSessionManager defaultConfig
            _ <- sessionEstablish mgr "a" $ sessionData Nothing
            sessionResumeOnlyOnce mgr "a" >>= (`shouldSatisfy` isJust)
            sessionResumeOnlyOnce mgr "a" >>= (`shouldSatisfy` isNothing)
    describe "newSessionTicketManager" $ do
        it "resumes a ticket only once for 0-RTT while a replay is fresh" $ do
            (mgr, kill) <- newSessionTicketManager' SessionTicket.defaultConfig
            Just ticket <- sessionEstablish mgr "" $ sessionData (Just 3600)
            sessionResumeOnlyOnce mgr ticket >>= (`shouldSatisfy` isJust)
            sessionResumeOnlyOnce mgr ticket >>= (`shouldSatisfy` isNothing)
            sessionResume mgr ticket >>= (`shouldSatisfy` isJust)
            -- twice the tolerance of 2 seconds and a second of margin
            threadDelay 5100000
            sessionResumeOnlyOnce mgr ticket >>= (`shouldSatisfy` isJust)
            kill
        it "remembers a ticket with a wrapped RTT as long as with a capped one" $ do
            (mgr, kill) <- newSessionTicketManager' SessionTicket.defaultConfig
            let wrapped t = t{estimatedRTT = Just (maxBound - 4)}
                sd = sessionData (Just 3600)
            Just ticket <-
                sessionEstablish mgr "" sd{sessionTicketInfo = wrapped <$> sessionTicketInfo sd}
            sessionResumeOnlyOnce mgr ticket >>= (`shouldSatisfy` isJust)
            -- beyond the 5 seconds for an RTT within 2 seconds
            threadDelay 5100000
            sessionResumeOnlyOnce mgr ticket >>= (`shouldSatisfy` isNothing)
            kill
    describe "Expiring" $ do
        it "prunes by the timer without access, and stops the timer" $ do
            e <- newMillis
            insert e "a" 200
            insert e "b" 400
            expiringArmed e `shouldReturn` True
            threadDelay 300000
            expiringSize e `shouldReturn` 1
            threadDelay 300000
            expiringSize e `shouldReturn` 0
            expiringArmed e `shouldReturn` False
        it "arms the timer again after it has stopped" $ do
            e <- newMillis
            insert e "a" 100
            threadDelay 300000
            expiringArmed e `shouldReturn` False
            insert e "b" 100
            expiringArmed e `shouldReturn` True
            threadDelay 300000
            expiringSize e `shouldReturn` 0
            expiringArmed e `shouldReturn` False
        it "prunes expired entries on access" $ do
            -- the timer waits 10 seconds at least
            e <- newExpiring millis 1000 10000 :: IO (Expiring String ())
            insert e "a" 100
            threadDelay 200000
            insert e "b" 1000
            expiringSize e `shouldReturn` 1
  where
    millis :: IO Int64
    millis = fromIntegral . (`div` 1000000) <$> getMonotonicTimeNSec
    -- pruned by the timer at most every 100 milliseconds
    newMillis :: IO (Expiring String ())
    newMillis = newExpiring millis 1000 100
    insert e k ms = modifyExpiring e $ \now q -> (Q.insert k (now + ms) () q, ())

-- | Session data with a TLS 1.3 ticket of the given lifetime, if any.  Only
-- fields that tls 2.4 has too are set.
sessionData :: Maybe Second -> SessionData
sessionData life =
    defaultSessionData
        { sessionVersion = TLS13
        , sessionCipher = 0x1301
        , sessionSecret = "secret"
        , sessionTicketInfo = ticketInfo <$> life
        }
  where
    ticketInfo l =
        TLS13TicketInfo{lifetime = l, ageAdd = 0, txrxTime = 0, estimatedRTT = Nothing}
