//! Guest-only VFS. Workspace blobs and Android pseudo-files retain their
//! metadata objects so open descriptions keep referring to an unlinked inode.
use pyo3::{
    exceptions::PyKeyError,
    prelude::*,
    types::{PyBytes, PyDict, PySet, PySlice},
};
use std::collections::{BTreeMap, BTreeSet};

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Files>()?;
    m.add_class::<Directories>()?;
    m.add_function(wrap_pyfunction!(read_file, m)?)?;
    m.add_function(wrap_pyfunction!(write_file, m)?)?;
    m.add_function(wrap_pyfunction!(truncate, m)?)?;
    Ok(())
}

fn parent(path: &str) -> &str {
    match path.rsplit_once('/') {
        Some(("", _)) => "/",
        Some((dir, _)) => dir,
        _ => "",
    }
}

#[derive(Default, Clone)]
#[pyclass(module = "stonemu.kernel._kernel")]
struct Directories {
    entries: BTreeSet<String>,
}
#[pymethods]
impl Directories {
    #[new]
    fn new() -> Self {
        Self {
            entries: BTreeSet::from(["/".to_string()]),
        }
    }
    fn __deepcopy__(&self, _memo: &Bound<'_, PyAny>) -> Self {
        self.clone()
    }
    fn __contains__(&self, path: &str) -> bool {
        self.entries.contains(path)
    }
    fn __richcmp__<'p>(
        &self,
        other: &Bound<'p, PyAny>,
        op: pyo3::basic::CompareOp,
    ) -> PyResult<Bound<'p, PyAny>> {
        let py = other.py();
        let ours = PySet::new(py, &self.entries)?;
        if let Ok(dirs) = other.extract::<PyRef<'_, Directories>>() {
            return ours.rich_compare(PySet::new(py, &dirs.entries)?, op);
        }
        ours.rich_compare(other, op)
    }
    fn __len__(&self) -> usize {
        self.entries.len()
    }
    fn __iter__<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        self.entries
            .iter()
            .collect::<Vec<_>>()
            .into_pyobject(py)?
            .call_method0("__iter__")
    }
    fn add(&mut self, path: String) {
        self.entries.insert(path);
    }
    fn update(&mut self, paths: &Bound<'_, PyAny>) -> PyResult<()> {
        for entry in paths.try_iter()? {
            self.add(entry?.extract()?);
        }
        Ok(())
    }
    fn discard(&mut self, path: &str) {
        self.entries.remove(path);
    }
    fn remove(&mut self, path: String) -> PyResult<()> {
        if !self.entries.remove(&path) {
            return Err(PyKeyError::new_err(path));
        }
        Ok(())
    }
}
#[derive(Default)]
#[pyclass(mapping, module = "stonemu.kernel._kernel")]
struct Files {
    entries: BTreeMap<String, Py<PyDict>>,
}
#[pymethods]
impl Files {
    #[new]
    fn new() -> Self {
        Self::default()
    }
    fn __len__(&self) -> usize {
        self.entries.len()
    }
    fn __contains__(&self, path: &str) -> bool {
        self.entries.contains_key(path)
    }
    fn __iter__<'p>(&self, py: Python<'p>) -> PyResult<Bound<'p, PyAny>> {
        self.keys().into_pyobject(py)?.call_method0("__iter__")
    }
    fn keys(&self) -> Vec<String> {
        self.entries.keys().cloned().collect()
    }
    fn items(&self, py: Python<'_>) -> Vec<(String, Py<PyDict>)> {
        self.entries
            .iter()
            .map(|(k, v)| (k.clone(), v.clone_ref(py)))
            .collect()
    }
    fn values(&self, py: Python<'_>) -> Vec<Py<PyDict>> {
        self.entries.values().map(|v| v.clone_ref(py)).collect()
    }
    #[pyo3(signature=(path,default=None))]
    fn get(&self, py: Python<'_>, path: &str, default: Option<Py<PyAny>>) -> Option<Py<PyAny>> {
        self.entries
            .get(path)
            .map(|v| v.clone_ref(py).into_any())
            .or(default)
    }
    fn __getitem__(&self, py: Python<'_>, path: String) -> PyResult<Py<PyAny>> {
        self.get(py, &path, None)
            .ok_or_else(|| PyKeyError::new_err(path))
    }
    fn __setitem__(&mut self, path: String, file: Py<PyDict>) {
        self.entries.insert(path, file);
    }
    fn __delitem__(&mut self, path: String) -> PyResult<()> {
        self.pop(path).map(drop)
    }
    fn pop(&mut self, path: String) -> PyResult<Py<PyDict>> {
        self.entries
            .remove(&path)
            .ok_or_else(|| PyKeyError::new_err(path))
    }
    fn __deepcopy__(&self, py: Python<'_>, memo: &Bound<'_, PyDict>) -> PyResult<Self> {
        let copy = py.import("copy")?.getattr("deepcopy")?;
        let mut out = Self::new();
        for (path, obj) in &self.entries {
            out.entries
                .insert(path.clone(), copy.call1((obj, memo))?.extract()?);
        }
        Ok(out)
    }
    fn children(&self, dirs: &Directories, path: &str) -> Vec<(String, bool)> {
        self.entries
            .keys()
            .chain(dirs.entries.iter())
            .filter(|k| k.as_str() != "/" && parent(k) == path)
            .map(|k| (k.clone(), dirs.entries.contains(k)))
            .collect()
    }
    fn mkdir(&self, mut dirs: PyRefMut<'_, Directories>, path: &str) -> i32 {
        if self.entries.contains_key(path) || dirs.entries.contains(path) {
            return -17;
        }
        if !dirs.entries.contains(parent(path)) {
            return -2;
        }
        dirs.add(path.to_owned());
        0
    }
    fn unlink(&mut self, mut dirs: PyRefMut<'_, Directories>, path: &str, directory: bool) -> i32 {
        if directory {
            if !dirs.entries.contains(path) || path == "/" {
                return if self.entries.contains_key(path) {
                    -20
                } else {
                    -2
                };
            }
            if !self.children(&dirs, path).is_empty() {
                return -39;
            }
            dirs.discard(path);
        } else if self.entries.remove(path).is_none() {
            return if dirs.entries.contains(path) { -21 } else { -2 };
        }
        0
    }
    fn rename(
        &mut self,
        mut dirs: PyRefMut<'_, Directories>,
        inodes: &Bound<'_, PyDict>,
        old: &str,
        new: &str,
    ) -> PyResult<i32> {
        if !self.entries.contains_key(old) && !dirs.entries.contains(old) {
            return Ok(-2);
        }
        if old == new {
            return Ok(0);
        }
        if old == "/" || new == "/" {
            return Ok(-22);
        }
        if !dirs.entries.contains(parent(new)) {
            return Ok(-2);
        }
        let prefix = format!("{old}/");
        if self.entries.contains_key(old) {
            if dirs.entries.contains(new) {
                return Ok(-21);
            }
            if let Some(file) = self.entries.remove(old) {
                self.entries.insert(new.to_owned(), file);
            }
        } else {
            if new.starts_with(&prefix) {
                return Ok(-22);
            }
            if self.entries.contains_key(new) {
                return Ok(-21);
            }
            if dirs.entries.contains(new) && !self.children(&dirs, new).is_empty() {
                return Ok(-39);
            }
            let dirs_to_move: Vec<_> = dirs
                .entries
                .iter()
                .filter(|p| p.as_str() == old || p.starts_with(&prefix))
                .cloned()
                .collect();
            for key in dirs_to_move {
                dirs.discard(&key);
                dirs.add(format!("{new}{}", &key[old.len()..]));
            }
            let files: Vec<_> = self
                .entries
                .keys()
                .filter(|p| p.starts_with(&prefix))
                .cloned()
                .collect();
            for key in files {
                if let Some(obj) = self.entries.remove(&key) {
                    self.entries
                        .insert(format!("{new}{}", &key[old.len()..]), obj);
                }
            }
        }
        inodes.call_method1("pop", (new, inodes.py().None()))?;
        for path in inodes.keys().extract::<Vec<String>>()? {
            if path == old || path.starts_with(&prefix) {
                inodes.set_item(
                    format!("{new}{}", &path[old.len()..]),
                    inodes.call_method1("pop", (path,))?,
                )?;
            }
        }
        Ok(0)
    }
}

fn range(py: Python<'_>, start: usize, end: usize) -> Bound<'_, PySlice> {
    PySlice::new(py, start as isize, end as isize, 1)
}

#[pyfunction]
pub fn read_file<'p>(
    file: &Bound<'p, PyAny>,
    offset: usize,
    length: usize,
) -> PyResult<Bound<'p, PyAny>> {
    let content = file.get_item("content")?;
    let end = content.len()?.min(offset.saturating_add(length));
    let start = offset.min(end);
    let py = file.py();
    if file.contains("mapped")? {
        let cache = file.get_item("mapped")?;
        let cached = end.min(cache.len()?);
        if start < cached {
            let data = cache.get_item(range(py, start, cached))?;
            if cached < end {
                data.call_method1("extend", (content.get_item(range(py, cached, end))?,))?;
            }
            return Ok(data);
        }
    }
    content.get_item(range(py, start, end))
}

fn resize(vfs: &Bound<'_, PyAny>, file: &Bound<'_, PyAny>, size: usize) -> PyResult<()> {
    let py = file.py();
    let len = file.get_item("content")?.len()?;
    if size == len {
        return Ok(());
    }
    if file.contains("mapped")? {
        let cache = file.get_item("mapped")?;
        let end = cache.len()?;
        for start in (size.min(len)..end).step_by(1 << 20) {
            let stop = (start + (1 << 20)).min(end);
            cache.set_item(
                range(py, start, stop),
                PyBytes::new_with(py, stop - start, |_| Ok(()))?,
            )?;
        }
    }
    let data = vfs.call_method1("writable_content", (file,))?;
    if size < len {
        data.del_item(range(py, size, len))?;
    } else {
        data.call_method1("extend", (PyBytes::new_with(py, size - len, |_| Ok(()))?,))?;
    }
    Ok(())
}

const MAX_FILE_SIZE: u64 = 512 << 20;

#[pyfunction]
pub fn truncate(vfs: &Bound<'_, PyAny>, record: &Bound<'_, PyAny>, length: u64) -> PyResult<i64> {
    if record.is_none() || record.get_item("flags")?.extract::<u64>()? & 0x200000 != 0 {
        return Ok(-9);
    }
    if record.contains("directory")? || record.get_item("flags")?.extract::<u64>()? & 3 == 0 {
        return Ok(-22);
    }
    if length > MAX_FILE_SIZE {
        return Ok(-27);
    }
    let file = record.get_item("file")?;
    let seals: u32 = file.call_method1("get", ("seals", 0))?.extract()?;
    let old = file.get_item("content")?.len()? as u64;
    if seals & 2 != 0 && length < old || seals & 4 != 0 && length > old {
        return Ok(-1);
    }
    resize(vfs, &file, length as usize)?;
    Ok(0)
}

#[pyfunction]
pub(crate) fn write_file(
    vfs: &Bound<'_, PyAny>,
    record: &Bound<'_, PyAny>,
    data: &Bound<'_, PyBytes>,
) -> PyResult<i64> {
    let file = record.get_item("file")?;
    let seals: u32 = file.call_method1("get", ("seals", 0))?.extract()?;
    if seals & (8 | 16) != 0 {
        return Ok(-1);
    }
    let len = file.get_item("content")?.len()?;
    let start = if record.get_item("flags")?.extract::<u64>()? & 0x400 != 0 {
        len
    } else {
        record.get_item("position")?.extract::<usize>()?
    };
    let n = data.as_bytes().len();
    let end = start.saturating_add(n);
    if end as u64 > MAX_FILE_SIZE {
        return Ok(-27);
    }
    if n == 0 {
        return Ok(0);
    }
    if end > len {
        resize(vfs, &file, end)?;
    }
    let py = file.py();
    vfs.call_method1("writable_content", (&file,))?
        .set_item(range(py, start, end), data)?;
    if file.contains("mapped")? {
        let cache = file.get_item("mapped")?;
        let stop = cache.len()?.min(end);
        if stop > start {
            cache.set_item(
                range(py, start, stop),
                PyBytes::new(py, &data.as_bytes()[..stop - start]),
            )?;
        }
    }
    record.set_item("position", end)?;
    Ok(n as i64)
}
