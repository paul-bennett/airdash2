-- |
-- Module      : Network.ProtoDict
-- Description : Top-level re-export module for proto-dict
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Convenience umbrella module re-exporting the dictionary AST and compiled
-- types ("Network.ProtoDict.Types"), parser ("Network.ProtoDict.Parser"),
-- recursive filesystem loader ("Network.ProtoDict.Loader"), and compiler /
-- lookup API ("Network.ProtoDict.Compile").
module Network.ProtoDict
  ( module Network.ProtoDict.Types
  , module Network.ProtoDict.Parser
  , module Network.ProtoDict.Loader
  , module Network.ProtoDict.Compile
  ) where

import Network.ProtoDict.Compile
import Network.ProtoDict.Loader
import Network.ProtoDict.Parser
import Network.ProtoDict.Types
