-- | The Record Protocol takes messages to be transmitted, fragments
-- the data into manageable blocks.  applies a MAC, encrypts, and
-- transmits the result.  Received data is decrypted, verified,
-- reassembled, and then delivered to higher-level clients.
module Network.TLS.Record.Types (
    Header (..),
    ProtocolType (..),
    packetType,

    -- * TLS Records
    Record (..),

    -- * TLS Record contents
    Plaintext (..),
    Ciphertext (..),

    -- * serialize record
    rawToRecord,
    recordToRaw,
    recordToHeader,
) where

import qualified Data.ByteString as B

import Network.TLS.Imports
import Network.TLS.Struct

-- | Represent a TLS record.
data Record a = Record ProtocolType Version a deriving (Show, Eq)

newtype Plaintext = Plaintext ByteString deriving (Show, Eq)
newtype Ciphertext = Ciphertext {fromCiphertext :: ByteString} deriving (Show, Eq)

-- | turn a record to send into a header and the pieces of the ciphertext,
-- not joined yet so that they are copied only once together with the header
recordToRaw :: Record [Ciphertext] -> (Header, [ByteString])
recordToRaw (Record pt ver cs) = (Header pt ver len, bss)
  where
    bss = map fromCiphertext cs
    len = fromIntegral $ sum $ map B.length bss

-- | turn a header and the bytes received into a record
rawToRecord :: Header -> ByteString -> Record Ciphertext
rawToRecord (Header pt ver _) = Record pt ver . Ciphertext

-- | turn a record into a header
recordToHeader :: Record Plaintext -> Header
recordToHeader (Record pt ver (Plaintext bytes)) = Header pt ver (fromIntegral $ B.length bytes)
