-- |
-- Module      : Airdash.Transport.Dial
-- Description : Re-export of Airdash.Common.Dial (RFC 8305 Happy Eyeballs dialling)
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Re-exports 'Airdash.Common.Dial' from @airdash-common@ for backwards
-- compatibility with existing @airdash@ callers.
module Airdash.Transport.Dial
  ( module Airdash.Common.Dial
  ) where

import Airdash.Common.Dial
