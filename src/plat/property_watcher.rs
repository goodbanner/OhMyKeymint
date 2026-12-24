// Copyright 2026 The Android Open Source Project
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use anyhow::{anyhow, Context, Result};

pub struct PropertyWatcher {
    name: String,
}

impl PropertyWatcher {
    pub fn new(name: &str) -> Result<Self> {
        Ok(Self { name: name.to_owned() })
    }

    pub fn read(&self) -> Result<String> {
        rsproperties::system_properties()
            .and_then(|props| props.get(self.name.as_str()))
            .map_err(|error| anyhow!("failed to read property '{}': {}", self.name, error))
    }

    /// Reads the current value, representing a property that is not published
    /// yet as `None` instead of an error. Early-boot callers use this to wait
    /// for a property service without treating ordinary absence as a failure.
    pub fn try_read(&self) -> Result<Option<String>> {
        rsproperties::system_properties()
            .and_then(|props| props.get(self.name.as_str()))
            .map(|value| Some(value))
            .or_else(|error| match error {
                rsproperties::Error::NotFound(_) => Ok(None),
                other => Err(anyhow!("failed to read property '{}': {}", self.name, other)),
            })
    }

    pub fn read_and_parse<T, F>(&self, mut f: F) -> Result<T>
    where
        F: FnMut(&str) -> Result<T>,
    {
        self.read().and_then(|value| f(value.as_str()))
    }

    pub fn wait(&self, old_value: Option<&str>) -> Result<()> {
        let system_props = rsproperties::system_properties()
            .map_err(|error| anyhow!("failed to open the property service: {}", error))?;
        let index = system_props
            .find(&self.name)
            .map_err(|error| anyhow!("failed to look up property '{}': {}", self.name, error))?
            .ok_or_else(|| anyhow!("Property '{}' not found", self.name))?;
        let serial = system_props
            .serial(index)
            .map_err(|error| anyhow!("failed to read property '{}' serial: {}", self.name, error))?;
        if let Some(old_value) = old_value {
            let current = self.read()?;
            if current != old_value {
                return Ok(());
            }
        }
        system_props.wait(index, serial)?;
        Ok(())
    }
}
