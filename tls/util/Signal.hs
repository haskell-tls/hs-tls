{-# LANGUAGE CPP #-}

-- | Signals as every util program takes them: the first SIGINT or SIGTERM
--   (Ctrl-C on Windows) runs the action, to stop gracefully, and a second
--   one of either kind ends the process.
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

-- | Running the action on the first interrupt.  On Unix the second one
--   takes its default action, ending the process; on Windows it throws
--   'UserInterrupt' to the main thread, which must be the caller, and
--   'Common.reportingErrors' exits with 130.
onInterrupt :: IO () -> IO ()
#if defined(mingw32_HOST_OS)
onInterrupt action = do
    mainThread <- myThreadId
    seen <- newIORef False
    let handler _ = do
            again <- atomicModifyIORef' seen $ \s -> (True, s)
            if again then throwTo mainThread UserInterrupt else action
    void $ installHandler $ Catch handler
#else
onInterrupt action = mapM_ (install $ CatchOnce first) signals
  where
    signals = [sigINT, sigTERM]
    install h sig = void $ installHandler sig h Nothing
    -- CatchOnce resets only the signal delivered; the other one is reset
    -- here, so that a second signal of either kind ends the process.
    first = mapM_ (install Default) signals >> action
#endif
