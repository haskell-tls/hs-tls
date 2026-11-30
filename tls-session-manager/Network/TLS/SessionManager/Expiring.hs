{-# LANGUAGE CPP #-}

-- | Entries which expire at their priorities, shared by the session
-- managers.  They are pruned on each access, and by a timer of the RTS
-- while any remains, with no thread of their own.  This module may change
-- without notice.
--
-- @since 0.1.5
module Network.TLS.SessionManager.Expiring (
    Expiring,
    newExpiring,
    modifyExpiring,
    expiringSize,
    expiringArmed,
) where

import Control.Concurrent (forkIO, threadDelay)
import Data.IORef
import GHC.Conc (labelThread)
import Data.OrdPSQ (OrdPSQ)
import qualified Data.OrdPSQ as Q
import System.Mem.Weak (Weak, deRefWeak)
#if !defined(mingw32_HOST_OS)
import Control.Concurrent (rtsSupportsBoundThreads)
import GHC.Event (getSystemTimerManager, registerTimeout)
#endif

import Network.TLS.Imports

-- | The entries, and whether the timer is armed.
type State k v = (OrdPSQ k Int64 v, Bool)

data Expiring k v = Expiring
    { expState :: IORef (State k v)
    , expTimer :: Timer k v
    }

-- | What the timer needs, the entries only weakly.
data Timer k v = Timer
    { tmWeak :: Weak (IORef (State k v))
    , tmClock :: IO Int64
    , tmMicro :: Int64
    , tmGap :: Int64
    }

-- | Entries whose priorities are times of the clock given, in units of
-- the microseconds given.  The timer fires no sooner than the gap, in the
-- same units, after it is armed.
newExpiring :: IO Int64 -> Int64 -> Int64 -> IO (Expiring k v)
newExpiring clock micro gap = do
    ref <- newIORef (Q.empty, False)
    weak <- mkWeakIORef ref (return ())
    return $ Expiring ref $ Timer weak clock (max 1 micro) (max 1 gap)

-- | Modifying the entries with the current time, the expired ones pruned.
-- The timer is armed when entries are left and it is not armed yet.
modifyExpiring
    :: Ord k
    => Expiring k v
    -> (Int64 -> OrdPSQ k Int64 v -> (OrdPSQ k Int64 v, a))
    -> IO a
modifyExpiring e f = do
    now <- tmClock $ expTimer e
    (next, a) <- atomicModifyIORef' (expState e) $ \(q, armed) ->
        let (q', a) = f now $ prune now q
            next
                | armed = Nothing
                | otherwise = earliest q'
         in ((q', armed || isJust next), (next, a))
    mapM_ (arm (expTimer e) now) next
    return a

prune :: Ord k => Int64 -> OrdPSQ k Int64 v -> OrdPSQ k Int64 v
prune now = snd . Q.atMostView now

earliest :: Ord k => OrdPSQ k Int64 v -> Maybe Int64
earliest q = (\(_, p, _) -> p) <$> Q.findMin q

-- The timer holds the entries weakly, so that it ends with them.
arm :: Ord k => Timer k v -> Int64 -> Int64 -> IO ()
arm t now p = after us fire
  where
    -- at most 1000 seconds so that it fits a 32-bit 'Int'
    us =
        fromIntegral $
            min (1000000000 `div` tmMicro t) (max (tmGap t) (p - now)) * tmMicro t
    fire = do
        mref <- deRefWeak $ tmWeak t
        forM_ mref $ \ref -> do
            now' <- tmClock t
            next <- atomicModifyIORef' ref $ \(q, _) ->
                let q' = prune now' q
                    next = earliest q'
                 in ((q', isJust next), next)
            mapM_ (arm t now') next

-- | Running the action after the microseconds given.
after :: Int -> IO () -> IO ()
#if defined(mingw32_HOST_OS)
after = afterThread
#else
after us action
    | rtsSupportsBoundThreads = do
        mgr <- getSystemTimerManager
        void $ registerTimeout mgr us action
    | otherwise = afterThread us action
#endif

-- Without the timer manager, a thread lives while the timer is armed.
afterThread :: Int -> IO () -> IO ()
afterThread us action = do
    tid <- forkIO $ threadDelay us >> action
    labelThread tid "tls-session-manager: pruning timer"

-- | The number of the entries, including expired ones not pruned yet.
expiringSize :: Expiring k v -> IO Int
expiringSize e = Q.size . fst <$> readIORef (expState e)

-- | Whether the timer is armed.
expiringArmed :: Expiring k v -> IO Bool
expiringArmed e = snd <$> readIORef (expState e)
