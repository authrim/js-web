export function createFakeIndexedDB(): IDBFactory {
  const databases = new Map<
    string,
    { stores: Map<string, Map<IDBValidKey, unknown>> }
  >();

  function createRequest<T>(operation: () => T): IDBRequest<T> {
    const request = {
      result: undefined as T,
      error: null,
      onsuccess: null as ((this: IDBRequest<T>, ev: Event) => unknown) | null,
      onerror: null as ((this: IDBRequest<T>, ev: Event) => unknown) | null,
    };

    queueMicrotask(() => {
      try {
        request.result = operation();
        request.onsuccess?.call(
          request as unknown as IDBRequest<T>,
          new Event("success"),
        );
      } catch (error) {
        request.error = error as DOMException;
        request.onerror?.call(
          request as unknown as IDBRequest<T>,
          new Event("error"),
        );
      }
    });

    return request as unknown as IDBRequest<T>;
  }

  function createDatabase(name: string): IDBDatabase {
    let database = databases.get(name);
    if (!database) {
      database = { stores: new Map() };
      databases.set(name, database);
    }

    const db = {
      objectStoreNames: {
        contains: (storeName: string) => database!.stores.has(storeName),
      },
      createObjectStore: (storeName: string) => {
        if (!database!.stores.has(storeName)) {
          database!.stores.set(storeName, new Map());
        }
        return {};
      },
      transaction: (storeName: string) => {
        const store = database!.stores.get(storeName);
        if (!store) {
          throw new Error(`Missing object store: ${storeName}`);
        }
        return {
          objectStore: () => ({
            get: (key: IDBValidKey) => createRequest(() => store.get(key)),
            put: (value: unknown, key: IDBValidKey) =>
              createRequest(() => {
                store.set(key, value);
                return key;
              }),
            delete: (key: IDBValidKey) =>
              createRequest(() => {
                store.delete(key);
                return undefined;
              }),
          }),
        };
      },
      close: () => {},
    };

    return db as unknown as IDBDatabase;
  }

  return {
    open: (name: string) => {
      const isNew = !databases.has(name);
      const request = {
        result: undefined as unknown as IDBDatabase,
        error: null,
        onsuccess: null as
          | ((this: IDBOpenDBRequest, ev: Event) => unknown)
          | null,
        onerror: null as
          | ((this: IDBOpenDBRequest, ev: Event) => unknown)
          | null,
        onupgradeneeded: null as
          | ((this: IDBOpenDBRequest, ev: IDBVersionChangeEvent) => unknown)
          | null,
      };

      queueMicrotask(() => {
        request.result = createDatabase(name);
        if (isNew) {
          request.onupgradeneeded?.call(
            request as unknown as IDBOpenDBRequest,
            new Event("upgradeneeded") as IDBVersionChangeEvent,
          );
        }
        request.onsuccess?.call(
          request as unknown as IDBOpenDBRequest,
          new Event("success"),
        );
      });

      return request as unknown as IDBOpenDBRequest;
    },
    deleteDatabase: (name: string) =>
      createRequest(() => {
        databases.delete(name);
        return undefined;
      }) as unknown as IDBOpenDBRequest,
  } as unknown as IDBFactory;
}
