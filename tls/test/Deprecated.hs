{-# OPTIONS_GHC -Wno-deprecations #-}

-- | Deprecated API still tested, so that the warning is silenced here only.
module Deprecated (requestCertificateSync) where

import Network.TLS

requestCertificateSync :: Context -> IO Bool
requestCertificateSync = requestCertificate
