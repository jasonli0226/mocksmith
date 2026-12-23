use std::io::Write;

use serde_json::Value;

use crate::error::Result;
use crate::io::{LimitedWriter, RecordWriter, map_limit_err};

pub struct JsonlWriter<W: Write> {
    out: LimitedWriter<W>,
}

impl<W: Write> JsonlWriter<W> {
    pub(crate) fn new(out: LimitedWriter<W>) -> Self {
        Self { out }
    }
}

impl<W: Write> RecordWriter for JsonlWriter<W> {
    fn write_record(&mut self, record: &Value) -> Result<()> {
        let line = serde_json::to_string(record)?;
        self.out.write_all(line.as_bytes()).map_err(map_limit_err)?;
        self.out.write_all(b"\n").map_err(map_limit_err)?;
        Ok(())
    }

    fn finish(mut self: Box<Self>) -> Result<u64> {
        self.out.flush().map_err(map_limit_err)?;
        Ok(self.out.bytes_written())
    }
}

pub struct JsonArrayWriter<W: Write> {
    out: LimitedWriter<W>,
    count: usize,
}

impl<W: Write> JsonArrayWriter<W> {
    pub(crate) fn new(mut out: LimitedWriter<W>) -> Result<Self> {
        out.write_all(b"[\n").map_err(map_limit_err)?;
        Ok(Self { out, count: 0 })
    }
}

impl<W: Write> RecordWriter for JsonArrayWriter<W> {
    fn write_record(&mut self, record: &Value) -> Result<()> {
        if self.count > 0 {
            self.out.write_all(b",\n").map_err(map_limit_err)?;
        }
        let body = serde_json::to_string_pretty(record)?;
        for (i, line) in body.lines().enumerate() {
            if i > 0 {
                self.out.write_all(b"\n").map_err(map_limit_err)?;
            }
            self.out.write_all(b"  ").map_err(map_limit_err)?;
            self.out.write_all(line.as_bytes()).map_err(map_limit_err)?;
        }
        self.count += 1;
        Ok(())
    }

    fn finish(mut self: Box<Self>) -> Result<u64> {
        if self.count > 0 {
            self.out.write_all(b"\n]\n").map_err(map_limit_err)?;
        } else {
            self.out.write_all(b"]\n").map_err(map_limit_err)?;
        }
        self.out.flush().map_err(map_limit_err)?;
        Ok(self.out.bytes_written())
    }
}
