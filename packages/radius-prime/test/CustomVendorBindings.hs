{-# LANGUAGE TemplateHaskell #-}
{-# OPTIONS_GHC -Wno-missing-export-lists -Wno-unused-top-binds #-}

module CustomVendorBindings where

import Network.Radius'.TH

$(generateDictionaryBindings "test/dictionary.custom")
