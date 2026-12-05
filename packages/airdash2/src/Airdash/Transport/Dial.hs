-- |
-- Module      : Airdash.Transport.Dial
-- Description : Re-export of Airdash.Common.Dial (RFC 8305 Happy Eyeballs dialing)
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Re-exports 'Airdash.Common.Dial' from @airdash2-common@ for backwards
-- compatibility with existing @airdash2@ callers.
module Airdash.Transport.Dial
  ( module Airdash.Common.Dial
  ) where

import Airdash.Common.Dial
