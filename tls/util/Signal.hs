{-# LANGUAGE CPP #-}

module Signal (onInterrupt) where

import Control.Monad (void)
#if defined(mingw32_HOST_OS)
import Control.Concurrent (myThreadId, throwTo)
import Control.Exception (AsyncException (UserInterrupt))
import Data.IORef
import GHC.ConsoleHandler
#else
import System.Posix.Signals
#endif

-- | Running the action on the first Ctrl-C (or SIGTERM on Unix) instead
--   of having the main thread interrupted.  A second one ends the
--   process: by the signal on Unix; on Windows it throws 'UserInterrupt'
--   to the main thread, which must be the caller, and
--   'Common.reportingIOErrors' exits with 1.
onInterrupt :: IO () -> IO ()
#if defined(mingw32_HOST_OS)
onInterrupt action = do
    tid <- myThreadId
    seen <- newIORef False
    let handler _ = do
            again <- atomicModifyIORef' seen $ \s -> (True, s)
            if again then throwTo tid UserInterrupt else action
    void $ installHandler $ Catch handler
#else
onInterrupt action = mapM_ (install $ CatchOnce first) signals
  where
    signals = [sigINT, sigTERM]
    install h sig = void $ installHandler sig h Nothing
    -- CatchOnce resets a signal when it is delivered, so a quick second
    -- one is not caught; the other signal is reset here.
    first = mapM_ (install Default) signals >> action
#endif
